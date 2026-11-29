// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:io';

import 'package:encrypt/encrypt.dart';
import 'package:html/parser.dart' as html;
import 'package:pointycastle/asymmetric/api.dart';

import '../../lib/core/campus_protocol.dart';

typedef CampusJson = Map<String, dynamic>;

class CampusError implements Exception {
  final String message;
  CampusError(this.message);
}
class CampusAuthRequired extends CampusError {
  CampusAuthRequired() : super('Campus authentication required. Run login-campus or import-campus locally.');
}
class CampusResponse {
  final Uri uri;
  final int status;
  final String text;
  CampusResponse(this.uri, this.status, this.text);
  dynamic get json => jsonDecode(text);
}

/// Cookie-based campus transport. Only HTTPS Fudan hosts are allowed.
/// Redirects are checked one at a time; credentials never go to an external host.
class CampusTransport {
  final Directory directory;
  final String? socksProxy;
  CampusTransport(this.directory, {this.socksProxy}) {
    directory.createSync(recursive: true);
    if (Process.runSync('chmod', ['700', directory.path]).exitCode != 0) {
      throw CampusError('Cannot protect campus session directory');
    }
  }
  File get cookies => File('${directory.path}/campus.cookies');
  static bool allowed(Uri uri) => uri.scheme == 'https' &&
      uri.userInfo.isEmpty && uri.port == 443 &&
      (uri.host == 'fudan.edu.cn' || uri.host.endsWith('.fudan.edu.cn'));
  void importCookies(String input) {
    // Netscape format, no arbitrary header injection and no external domains.
    final rows = <String>['# Netscape HTTP Cookie File'];
    for (final line in const LineSplitter().convert(input)) {
      if (line.isEmpty || (line.startsWith('#') && !line.startsWith('#HttpOnly_'))) continue;
      final fields = line.split('\t');
      if (fields.length != 7) throw CampusError('Invalid Netscape cookie format');
      final domain = fields[0].replaceFirst('#HttpOnly_', '').replaceFirst(RegExp(r'^\.'), '');
      if (!allowed(Uri.https(domain)) || fields[5].isEmpty) {
        throw CampusError('Cookie domain is not a Fudan host');
      }
      rows.add(line);
    }
    if (rows.length == 1) throw CampusError('No campus cookies supplied');
    final next = File('${cookies.path}.new');
    next.writeAsStringSync('${rows.join('\n')}\n', flush: true);
    if (Process.runSync('chmod', ['600', next.path]).exitCode != 0) {
      next.deleteSync();
      throw CampusError('Cannot secure campus cookies');
    }
    next.renameSync(cookies.path);
  }

  Future<CampusResponse> request(String url, {String method = 'GET',
      CampusJson? body, bool form = false}) async {
    var uri = Uri.parse(url);
    for (var hop = 0; hop < 12; hop++) {
      if (!allowed(uri)) throw CampusError('Rejected external or insecure campus redirect');
      final next = File('${cookies.path}.next');
      if (next.existsSync()) next.deleteSync();
      final proxy = socksProxy;
      if (proxy != null && proxy.isNotEmpty) {
        final u = Uri.parse(proxy);
        if (u.scheme != 'socks5h' || u.host.isEmpty || u.userInfo.isNotEmpty) {
          throw CampusError('Invalid campus SOCKS proxy');
        }
      }
      final payload = body == null ? null : form
          ? Uri(queryParameters: body.map((k,v)=>MapEntry(k,v.toString()))).query
          : jsonEncode(body);
      final config = [
        'url = ${jsonEncode(uri.toString())}',
        'request = ${jsonEncode(method)}',
        'user-agent = "Mozilla/5.0 DanXi-Headless"',
        if (proxy != null && proxy.isNotEmpty) 'proxy = ${jsonEncode(proxy)}',
        if (cookies.existsSync()) 'cookie = ${jsonEncode(cookies.path)}',
        'cookie-jar = ${jsonEncode(next.path)}',
        if (payload != null) 'header = "Content-Type: ${form ? 'application/x-www-form-urlencoded' : 'application/json'}"',
        if (payload != null) 'data-binary = ${jsonEncode(payload)}',
      ].join('\n');
      final process = await Process.start('curl', [
        '-q','--config','-','--silent','--show-error','--connect-timeout','12',
        '--max-time','35','--max-filesize','4194304',
        '--write-out','\n%{http_code}\n%{redirect_url}',
      ]);
      final stdoutFuture = utf8.decoder.bind(process.stdout).join();
      final stderrFuture = process.stderr.drain<void>();
      process.stdin.write(config);
      await process.stdin.close();
      final output = await stdoutFuture;
      await stderrFuture;
      if (await process.exitCode != 0) {
        if (next.existsSync()) next.deleteSync();
        throw CampusError('Campus network request failed');
      }
      if (next.existsSync()) {
        if (Process.runSync('chmod', ['600', next.path]).exitCode != 0) {
          next.deleteSync();
          throw CampusError('Cannot secure campus cookies');
        }
        next.renameSync(cookies.path);
      }
      final end = output.lastIndexOf('\n');
      final prior = end < 0 ? -1 : output.lastIndexOf('\n', end-1);
      if (prior < 0) throw CampusError('Invalid campus transport response');
      final status = int.parse(output.substring(prior+1,end));
      final redirect = output.substring(end+1);
      if (status >= 300 && status < 400 && redirect.isNotEmpty) {
        final target = uri.resolve(redirect);
        if (!allowed(target)) throw CampusError('Rejected external or insecure campus redirect');
        if (status == 303 || ((status == 301 || status == 302) && method == 'POST')) {
          method = 'GET';
          body = null;
        } else if (body != null && target.host != uri.host) {
          throw CampusError('Rejected cross-host credential redirect');
        }
        uri = target;
        continue;
      }
      if (status == 401 || status == 403) throw CampusAuthRequired();
      if (status < 200 || status >= 300) throw CampusError('Campus HTTP $status');
      return CampusResponse(uri,status,output.substring(0,prior));
    }
    throw CampusError('Too many campus redirects');
  }
}

class CampusClient {
  final CampusTransport transport;
  CampusClient(this.transport);
  static const idHost = 'id.fudan.edu.cn';
  static const uisHost = 'uis.fudan.edu.cn';
  File get identity => File('${transport.directory.path}/campus-identity');
  bool get hasSession => transport.cookies.existsSync();

  Uri? ticket(String text, Uri source) {
    final doc = html.parse(text);
    final action = doc.querySelector('#logon')?.attributes['action'];
    final value = doc.querySelector('#ticket')?.attributes['value'];
    if (action == null || value == null) return null;
    final uri = source.resolve(action);
    if (!CampusTransport.allowed(uri)) throw CampusError('Invalid ticket target');
    return uri.replace(queryParameters:{...uri.queryParameters,'ticket':value});
  }

  Future<CampusResponse> get(String url) async {
    var response = await transport.request(url);
    if (response.uri.host == idHost) {
      final target = ticket(response.text, response.uri);
      if (target != null) response = await transport.request(target.toString());
    }
    if ([idHost,uisHost].contains(response.uri.host) ||
        response.uri.host != Uri.parse(url).host) throw CampusAuthRequired();
    return response;
  }

  /// Ports the upstream Neo authentication exchange without any GUI dependency.
  /// An actual CAPTCHA/2FA challenge is not bypassed: report auth required.
  Future<void> login(String username, String password) async {
    final first = await transport.request(CampusProtocol.timetable);
    if (first.uri.host != Uri.parse(CampusProtocol.timetable).host) {
      if (first.uri.host != idHost) throw CampusAuthRequired();
      var target = ticket(first.text,first.uri);
      if (target == null) {
        final params = Uri.parse('https://$idHost/${first.uri.fragment}').queryParameters;
        final lck=params['lck'], entity=params['entityId'];
        if (lck==null || entity==null) throw CampusAuthRequired();
        final methods = (await transport.request('https://$idHost/idp/authn/queryAuthMethods',
          method:'POST',body:{'lck':lck,'entityId':entity})).json;
        if (methods['second']==true || methods['data'] is! List) throw CampusAuthRequired();
        final method=(methods['data'] as List).where((m)=>m is Map && m['moduleCode']=='userAndPwd').firstOrNull;
        if (method==null || method['authChainCode'] is! String) throw CampusAuthRequired();
        final key=(await transport.request('https://$idHost/idp/authn/getJsPublicKey',method:'POST')).json['data'];
        if(key is! String) throw CampusError('Invalid Neo public key');
        final rsa=RSAKeyParser().parse('-----BEGIN PUBLIC KEY-----\n$key\n-----END PUBLIC KEY-----') as RSAPublicKey;
        final encrypted=Encrypter(RSA(publicKey:rsa,encoding:RSAEncoding.PKCS1)).encrypt(password).base64;
        final login=(await transport.request('https://$idHost/idp/authn/authExecute',method:'POST',body:{
          'authModuleCode':'userAndPwd','authChainCode':method['authChainCode'],
          'entityId':entity,'requestType':'chain_type','lck':lck,
          'authPara':{'loginName':username,'password':encrypted,'verifyCode':''},
        })).json;
        if (login['loginToken'] is! String) {
          if ((login['message']??'').toString().contains('用户名或密码错误')) {
            throw CampusError('Campus credentials invalid; no automatic retries');
          }
          throw CampusAuthRequired();
        }
        final result=await transport.request('https://$idHost/idp/authCenter/authnEngine',
          method:'POST',body:{'loginToken':login['loginToken']},form:true);
        target=ticket(result.text,result.uri);
        if (target==null) throw CampusAuthRequired();
      }
      await transport.request(target.toString());
    }
    // Validate the actual service data, not merely a successful HTTP status.
    await semesters();
    saveIdentity(username);
  }

  void saveIdentity(String username) {
    if (!RegExp(r'^\d{5,20}$').hasMatch(username)) throw CampusError('Expected a campus student number');
    identity.writeAsStringSync(username,flush:true);
    if (Process.runSync('chmod',['600',identity.path]).exitCode!=0) {
      throw CampusError('Cannot protect campus identity');
    }
  }

  Future<CampusJson> semesters() async {
    final text=(await get(CampusProtocol.timetable)).text;
    final rows=CampusProtocol.semesterRows(text);
    final defaultId=html.parse(text).querySelector('#allSemesters option')?.attributes['value'];
    if(defaultId==null) throw CampusError('Cannot determine current semester');
    return {'default_semester_id':defaultId,'semesters':[
      for(final row in rows.reversed)
        if(row is Map && row['id']!=null)
          {'id':row['id'].toString(),'name':row['name'],
           'start_date':row['startDate'],'end_date':row['endDate'],
           'monday_start_date':DateTime.tryParse(row['startDate']?.toString()??'')
              ?.add(const Duration(days:1)).toIso8601String().split('T').first}
    ]};
  }

  Future<(String,CampusJson)> studentTable(String? semester) async {
    final sem=semester??(await semesters())['default_semester_id'] as String;
    if(!RegExp(r'^\d{1,10}$').hasMatch(sem)) throw CampusError('Invalid semester ID');
    final data=(await get(CampusProtocol.timetableData(sem))).json;
    final rows=data['studentTableVms'];
    if(rows is! List || rows.isEmpty || rows.first is! Map<String,dynamic>) {
      throw CampusError('Invalid timetable response');
    }
    return (sem,rows.first as CampusJson);
  }
  Future<CampusJson> timetable(String? semester) async {
    final (sem,vm)=await studentTable(semester);
    final activities=vm['activities'];
    if(activities is! List) throw CampusError('Timetable activities missing');
    return {'semester_id':sem,'weekday_convention':'Monday=1, Sunday=7','week_convention':'Monday-start',
      'courses':[for(final a in activities) {
        'course_name':a['courseName'],'lesson_code':a['lessonCode'],'room':a['room'],
        'teachers':a['teachers'],'weekday':a['weekday'],'start_unit':a['startUnit'],
        'end_unit':a['endUnit'],'weeks':CampusProtocol.mondayWeeks(a),
      }]};
  }
  Future<List<dynamic>> exams() async {
    final (_,vm)=await studentTable(null);
    final student=vm['id'];
    if(student is! int) throw CampusError('Missing JWGL student ID');
    final document=html.parse((await get(CampusProtocol.exams('$student'))).text);
    if(document.querySelector('table.exam-table')==null) throw CampusError('Exam table missing');
    final result=<CampusJson>[];
    for(final row in document.querySelectorAll('table.exam-table tbody tr:not(.tr-empty):not([data-finished="true"])')) {
      final cells=row.querySelectorAll('td');
      if(cells.length<4) continue;
      final location=cells[0].querySelectorAll('span').map((s)=>s.text.trim()).toList();
      final spans=cells[1].querySelector('div')?.querySelectorAll('span')??[];
      result.add({'time':cells[0].querySelector('.time')?.text.trim(),'location':location.join(' '),
        'course_name':spans.isNotEmpty?spans[0].text.trim():cells[1].text.trim(),
        'course_code':spans.length>1?spans[1].text.trim():null,
        'exam_category':spans.length>2?spans[2].text.trim():null,
        'exam_type':cells[1].querySelector('.tag-span')?.text.trim(),'note':cells[2].text.trim()});
    }
    return result;
  }
  Future<CampusJson> grades(String? semester) async {
    final (sem,vm)=await studentTable(semester);
    final student=vm['id'];
    if(student is! int) throw CampusError('Missing JWGL student ID');
    final rows=(await get(CampusProtocol.grades('$student',sem))).json['semesterId2studentGrades']?[sem];
    if(rows is! List) throw CampusError('Grade data missing for semester');
    return {'semester_id':sem,'grades':[for(final row in rows) {
      'course_code':row['lessonCode']??row['courseCode'],
      'course_name':row['courseName']??row['courseNameEn'],
      'course_type':row['courseModuleTypeName']??row['courseType'],
      'grade':row['gaGrade'],'grade_point':row['gp'],
    }]};
  }
  Future<CampusJson> gpa() async {
    if(!identity.existsSync()) throw CampusError('Local identity required for own GPA filtering');
    final (_,vm)=await studentTable(null);
    final student=vm['id'];
    if(student is! int) throw CampusError('Missing JWGL student ID');
    final doc=html.parse((await get(CampusProtocol.gpaIndex('$student'))).text);
    final grade=doc.querySelector('input[name="grade"]')?.attributes['value'];
    final dept=doc.querySelector('input[name="departmentAssoc"]')?.attributes['value'];
    if(grade==null||dept==null||!RegExp(r'^\d+$').hasMatch(grade)||!RegExp(r'^\d+$').hasMatch(dept)) throw CampusError('GPA parameters unavailable');
    final rows=(await get(CampusProtocol.gpa('$student',grade,dept))).json['data'];
    if(rows is! List) throw CampusError('GPA data missing');
    final own=rows.where((r)=>r is Map && r['code'].toString()==identity.readAsStringSync().trim()).firstOrNull;
    if(own==null) throw CampusError('No GPA record matched local identity');
    return {'gpa':own['gpa'],'credits':own['credit'],'rank':own['ranking'],'major':own['major'],'department':own['department']};
  }
  Future<CampusJson> cardBalance() async {
    await get(CampusProtocol.cardLogin);
    final doc=html.parse((await get(CampusProtocol.cardDetail)).text);
    final cash=doc.querySelector('.payway-box-bottom-item>p')?.text.trim();
    if(cash==null||cash.isEmpty) throw CampusError('Card balance not found');
    return {'balance_display':cash};
  }
  Future<CampusJson> dorm() async {
    final data=(await get(CampusProtocol.dorm)).json['d'];
    if(data is! Map || data['fj_surplus']==null) throw CampusError('Dorm electricity data missing');
    return {'available':data['fj_surplus'],'used':data['fj_used'],'updated':data['fj_update_time']};
  }
  Future<List<dynamic>> notices(int page) async {
    if(page<1||page>50) throw CampusError('Invalid notice page');
    const base='https://jwc.fudan.edu.cn';
    final doc=html.parse((await get('$base/9397/list${page==1?'':page}.htm')).text);
    final rows=doc.querySelectorAll('.wp_article_list_table > tbody > tr > td > table > tbody');
    if(rows.isEmpty && doc.querySelector('.wp_article_list_table')==null) throw CampusError('Notice list not found');
    return [for(final row in rows) if(row.querySelector('a')!=null) {
      'title':row.querySelector('a')!.text.trim(),
      'url':Uri.parse(base).resolve(row.querySelector('a')!.attributes['href']??'').toString(),
      'date':row.querySelectorAll('td').length>1?row.querySelectorAll('td')[1].text.trim():null,
    }];
  }
}
