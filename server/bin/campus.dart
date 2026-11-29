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
      CampusJson? body, bool form = false, bool multipart = false, Map<String,String>? headers, bool anonymousRoom = false}) async {
    var uri = Uri.parse(url);
    for (var hop = 0; hop < 12; hop++) {
      final publicRoom = anonymousRoom && uri.scheme=='http' && uri.host=='10.64.130.6' && uri.port==80 && uri.userInfo.isEmpty;
      if (!allowed(uri) && !publicRoom) throw CampusError('Rejected external or insecure campus redirect');
      if (anonymousRoom && (!publicRoom || method!='GET' || body!=null || headers!=null)) throw CampusError('Invalid anonymous room request');
      final next = File('${cookies.path}.next');
      if (next.existsSync()) next.deleteSync();
      final proxy = socksProxy;
      if (proxy != null && proxy.isNotEmpty) {
        final u = Uri.parse(proxy);
        if (u.scheme != 'socks5h' || u.host.isEmpty || u.userInfo.isNotEmpty) {
          throw CampusError('Invalid campus SOCKS proxy');
        }
      }
      final payload = body == null || multipart ? null : form
          ? Uri(queryParameters: body.map((k,v)=>MapEntry(k,v.toString()))).query
          : jsonEncode(body);
      final config = [
        'url = ${jsonEncode(uri.toString())}',
        'request = ${jsonEncode(method)}',
        'user-agent = "Mozilla/5.0 DanXi-Headless"',
        if (proxy != null && proxy.isNotEmpty) 'noproxy = ""',
        if (proxy != null && proxy.isNotEmpty) 'proxy = ${jsonEncode(proxy)}',
        if (!anonymousRoom && cookies.existsSync()) 'cookie = ${jsonEncode(cookies.path)}',
        if (!anonymousRoom) 'cookie-jar = ${jsonEncode(next.path)}',
        if (headers != null) for (final entry in headers.entries) 'header = '+jsonEncode(entry.key+': '+entry.value),
        if (payload != null) 'header = "Content-Type: ${form ? 'application/x-www-form-urlencoded' : 'application/json'}"',
        if (multipart && body != null) for (final entry in body.entries) 'form-string = '+jsonEncode(entry.key+'='+entry.value.toString()),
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
      if (!anonymousRoom && next.existsSync()) {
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
        if (anonymousRoom || !allowed(target)) throw CampusError('Rejected external or insecure campus redirect');
        if (status == 303 || ((status == 301 || status == 302) && method == 'POST')) {
          method = 'GET';
          body = null;
          multipart = false;
          headers = null;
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
  final String? username, password;
  File get _attemptFile => File(transport.directory.path + '/auth-attempt.json');
  DateTime? get _lastLoginAttempt {
    try {
      return DateTime.tryParse(jsonDecode(_attemptFile.readAsStringSync())['at'] as String);
    } catch (_) { return null; }
  }
  void _recordAttempt() {
    final next=File(_attemptFile.path+'.new');
    next.writeAsStringSync(jsonEncode({'at':DateTime.now().toUtc().toIso8601String()}),flush:true);
    if (Process.runSync('chmod',['600',next.path]).exitCode!=0) throw CampusError('Cannot protect authentication state');
    next.renameSync(_attemptFile.path);
  }
  String? _lastLoginError;
  CampusClient(this.transport, {this.username, this.password});
  bool get autoLoginConfigured => username != null && username!.isNotEmpty &&
      password != null && password!.isNotEmpty;
  String? get lastLoginError => _lastLoginError;
  bool get _inCooldown => _lastLoginAttempt != null &&
      DateTime.now().difference(_lastLoginAttempt!) < const Duration(minutes: 15);

  Future<T> withAuth<T>(Future<T> Function() action, {String? service}) async {
    try { return await action(); }
    on CampusAuthRequired {
      if (!autoLoginConfigured) rethrow;
      if (_inCooldown) throw CampusError(_lastLoginError ?? 'Campus login cooldown active');
      _recordAttempt();
      try {
        if(service == null) { await login(username!, password!); }
        else { await authenticateService(service,username!,password!); }
        _lastLoginError = null;

      } on CampusError catch(e) {
        _lastLoginError = e.message;
        rethrow;
      } catch (_) {
        _lastLoginError = 'Campus login failed; inspect authentication state locally';
        throw CampusError(_lastLoginError!);
      }
      final result=await action();
      if (_attemptFile.existsSync()) _attemptFile.deleteSync();
      return result;
    }
  }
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

  Future<CampusResponse> get(String url, {String method = 'GET', CampusJson? body, bool form = false, bool multipart = false, Map<String,String>? headers}) async {
    var response = await transport.request(url, method:method, body:body, form:form, multipart:multipart, headers:headers);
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
    if (!RegExp(r'^\d{5,20}$').hasMatch(username)) throw CampusError('Expected a campus student number');
    await authenticateService(CampusProtocol.timetable,username,password);
    await semesters();
    saveIdentity(username);
  }
  Future<void> authenticateService(String service,String username,String password) async {
    if(!RegExp(r'^\d{5,20}$').hasMatch(username)) throw CampusError('Expected a campus student number');
    var first=await transport.request(service);
    if(first.uri.host==uisHost) {
      first=await legacyLogin(first,username,password);
    }
    if (first.uri.host != Uri.parse(service).host || first.uri.host==uisHost) {
      if (first.uri.host != idHost) {
        if(first.uri.host==uisHost) throw CampusAuthRequired();
        if(!CampusTransport.allowed(first.uri)) throw CampusAuthRequired();
        return;
      }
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
  }
  Future<CampusResponse> legacyLogin(CampusResponse page,String username,String password) async {
    if(page.uri.host!=uisHost || page.uri.scheme!='https') throw CampusAuthRequired();
    final doc=html.parse(page.text);
    final passwordField=doc.querySelector('input[name="password"]');
    final userField=doc.querySelector('input[name="username"]');
    if(passwordField==null||userField==null) throw CampusAuthRequired();
    final form=doc.querySelectorAll('form').where((f)=>f.querySelector('input[name="password"]')!=null && f.querySelector('input[name="username"]')!=null).firstOrNull;
    if(form==null) throw CampusAuthRequired();
    if(form.querySelector('input[name="captcha"],input[name="verifyCode"],input[name="captchaCode"]')!=null ||
        page.text.contains('请输入验证码')) throw CampusError('UIS CAPTCHA requires manual authentication');
    final action=page.uri.resolve(form.attributes['action']??page.uri.toString());
    if(action.host!=uisHost||!CampusTransport.allowed(action)) throw CampusError('Rejected UIS credential target');
    final body=<String,dynamic>{};
    for(final input in form.querySelectorAll('input')) {
      final name=input.attributes['name'];
      final type=input.attributes['type']??'text';
      if(name!=null && type!='button' && type!='submit' && type!='checkbox') {
        body[name]=input.attributes['value']??'';
      }
    }
    body['username']=username;
    body['password']=password;
    final result=await transport.request(action.toString(),method:'POST',body:body,form:true);
    if(result.uri.host==uisHost) {
      if(result.text.contains('密码有误')) throw CampusError('UIS credentials invalid; no automatic retries');
      if(result.text.contains('弱密码提示')) throw CampusError('UIS password policy requires manual action');
      throw CampusAuthRequired();
    }
    return result;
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
    final (_,vm)=await studentTable(null);
    if(!identity.existsSync()) throw CampusError('Local identity required for own GPA filtering');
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
  Future<CampusJson> cardTransactions(int days, int maxPages) async {
    if(days<1||days>90||maxPages<1||maxPages>30) throw CampusError('Invalid transaction range');
    await get(CampusProtocol.cardLogin);
    const base='https://ecard.fudan.edu.cn/epay/consume';
    final doc=html.parse((await get('$base/index')).text);
    final csrf=doc.querySelector('meta[name="_csrf"]')?.attributes['content'];
    if(csrf==null||csrf.isEmpty) throw CampusAuthRequired();
    final end=DateTime.now().toUtc().add(const Duration(hours:8));
    final start=end.subtract(Duration(days:days));
    String date(DateTime d)=>d.toIso8601String().split('T').first;
    final request=<String,dynamic>{
      'aaxmlrequest':'true','pageNo':'1','tabNo':'1','pager.offset':'10',
      'tradename':'','starttime':date(start),'endtime':date(end),'timetype':'1',
      '_tradedirect':'on','_csrf':csrf,
    };
    final result=<CampusJson>[];
    int? totalPages;
    int fetched=0;
    for(var page=1;page<=maxPages;page++) {
      request['pageNo']=page.toString();
      final text=(await get('$base/query',method:'POST',body:request,form:true,headers:{
        'Accept':'text/xml','Origin':'https://ecard.fudan.edu.cn','Referer':'$base/index',
      })).text;
      final cdata=RegExp(r'<!\[CDATA\[([\s\S]*?)\]\]>').firstMatch(text)?.group(1);
      if(cdata==null) throw CampusError('Campus card transaction response changed');
      final rows=html.parse(cdata).querySelectorAll('tbody tr');
      totalPages ??= int.tryParse(RegExp(r'</b>/\s*(\d+)\s*页').firstMatch(text)?.group(1)??'');
      fetched=page;
      for(final row in rows) {
        final cells=row.querySelectorAll('td');
        if(cells.length<4||cells[0].children.length<2||cells[1].children.isEmpty) continue;
        result.add({
          'date':cells[0].children[0].text.trim().replaceAll('.','-'),
          'time':cells[0].children[1].text.trim(),
          'type':cells[1].children[0].text.trim(),
          'location':cells[2].text.trim(),
          'payment':cells[3].text.trim(),
        });
      }
      if(rows.isEmpty||(totalPages!=null&&page>=totalPages)) break;
    }
    return {'start_date':date(start),'end_date':date(end),'pages_fetched':fetched,
      'total_pages':totalPages,'complete':totalPages!=null&&fetched>=totalPages,'transactions':result};
  }
  Future<List<dynamic>> libraryOccupancy() async {
    final data=(await transport.request('https://mlibrary.fudan.edu.cn/api/common/h5/getspaceseat',method:'POST')).json['data'];
    if(data is! List) throw CampusError('Library occupancy data missing');
    return [for(final item in data) {'campus':item['campusName'],'in_number':item['inNum']}];
  }
  Future<List<dynamic>> rooms(String building,String date) async {
    if(!RegExp(r'^[A-Za-z0-9_\-\u4e00-\u9fff]{1,30}$').hasMatch(building) ||
       !RegExp(r'^\d{4}-\d{2}-\d{2}$').hasMatch(date) || DateTime.tryParse(date)==null) throw CampusError('Invalid building/date');
    if(transport.socksProxy==null||transport.socksProxy!.isEmpty) throw CampusError('Room query requires campus SOCKS proxy');
    const host='http://10.64.130.6';
    final query={'b':building,'day':date};
    final ids=(await transport.request(Uri.parse('$host/daystatus.asp').replace(queryParameters:query).toString(),anonymousRoom:true)).text;
    final detail=(await transport.request(Uri.parse('$host/').replace(queryParameters:{...query,'c':'','p':''}).toString(),anonymousRoom:true)).text;
    return parseRooms(ids,detail);
  }
  static List<dynamic> parseRooms(String ids,String detail) {
    final raw=RegExp(r'"status"\s*:\s*(\[.*?\])',dotAll:true).firstMatch(ids)?.group(1);
    if(raw==null) throw CampusError('Room status response changed');
    final list=jsonDecode(raw) as List;
    final result=<CampusJson>[];
    for(var i=0;i<list.length;i++) {
      final room=list[i];
      final start=detail.indexOf('"c'+room['id'].toString()+'"');
      final end=i+1<list.length?detail.indexOf('"r'+list[i+1]['id'].toString()+'"',start<0?0:start):detail.indexOf('innerHTML',start<0?0:start);
      if(start<0||end<=start) continue;
      final section=detail.substring(start,end);
      final capacity=RegExp(r'>(\d+)<').firstMatch(section)?.group(1);
      final busy=RegExp(r'<td style="background-color.*?>(.*?)</td>',dotAll:true).allMatches(section).map((m)=>(m.group(1)??'').trim().isNotEmpty).toList();
      if(busy.isEmpty) continue;
      busy.removeLast();
      result.add({'room':room['room'],'capacity':capacity,'busy_by_slot':busy});
    }
    if(list.isNotEmpty&&result.isEmpty) throw CampusError('Room timetable format changed');
    return result;
  }
  Future<List<dynamic>> bus(bool holiday) async {
    final data=(await get(CampusProtocol.bus,method:'POST',body:{'holiday':holiday?'1':'0'},multipart:true)).json;
    final rows=data['d']?['data'];
    if(rows is! List) throw CampusError('Bus timetable data missing');
    return [for(final route in rows) if(route['lists'] is List)
      for(final row in route['lists']) if((row['stime']??'').toString().isNotEmpty||(row['etime']??'').toString().isNotEmpty)
        {'from':row['start'],'to':row['end'],'start_time':row['stime']?.toString().replaceAll('.',':'),
          'end_time':row['etime']?.toString().replaceAll('.',':'),'direction':switch(row['arrow']?.toString()) {'1'=>'both','2'=>'reverse','3'=>'forward',_=>'unspecified'},
          'holiday_run':row['holiday']?.toString()=='1'}];
  }
  Future<List<dynamic>> dining(int campus) async {
    if(campus<0||campus>=CampusProtocol.campuses.length) throw CampusError('Invalid campus index');
    return parseDining((await get(CampusProtocol.dining)).text,campus);
  }
  static List<dynamic> parseDining(String text,int campus) {
    if(text.contains('仅')) throw CampusError('Dining occupancy unavailable outside published meal periods');
    final doc=html.parse(text);
    for(final script in doc.querySelectorAll('script')) {
      final arrays=RegExp(r'\[[^\[\]]*\]').allMatches(script.text.replaceAll(r'\n','-')).toList();
      final i=campus*3;
      if(arrays.length<i+3) continue;
      try {
        final names=jsonDecode(arrays[i].group(0)!.replaceAll("'",'"')) as List;
        final counts=jsonDecode(arrays[i+1].group(0)!.replaceAll("'",'"')) as List;
        final caps=jsonDecode(arrays[i+2].group(0)!.replaceAll("'",'"')) as List;
        if(names.isEmpty||names.length!=counts.length||names.length!=caps.length) continue;
        return [for(var j=0;j<names.length;j++) {'name':names[j].toString(),'current':int.parse(counts[j].toString()),'capacity':int.parse(caps[j].toString())}];
      } catch (_) {continue;}
    }
    throw CampusError('Dining occupancy response format changed');
  }
  Future<List<dynamic>> allGrades() async {
    final data=(await get(CampusProtocol.allGrades,method:'POST',body:{'start':0,'length':100})).json;
    final rows=data['data'];
    if(rows is! List) throw CampusError('Historical grades data missing');
    return [for(final row in rows) if(row is List&&row.length>=7) {
      'course_code':row[0],'year':row[1],'semester':row[2],'course_name':row[3],
      'credits':row[4],'grade':row[5],'grade_point':row[6]}];
  }
  Future<List<dynamic>> cardInfo() async {
    final rows=(await get(CampusProtocol.cardInfo,method:'POST')).json['data'];
    if(rows is! List) throw CampusError('Card details missing');
    // Do not expose card identifier or payment credential to the model.
    return [for(final row in rows) if(row is List&&row.length>=6)
      {'status':row[2],'permission':row[3],'expiry':row[4],'balance':row[5]}];
  }
  Future<CampusJson> electricityHistory(int offset,int size) async {
    final data=(await get(CampusProtocol.electricityHistory,method:'POST',multipart:true,body:{'draw':2,'start':offset,'length':size})).json;
    final rows=data['data'];
    if(rows is! List) throw CampusError('Electricity history missing');
    return {'offset':offset,'total':data['recordsTotal'],'records':[for(final row in rows)
      if(row is List&&row.length>=6) {'date':row[4],'amount_kwh':row[5]}]};
  }
  Future<CampusJson> exercise() async {
    final doc=html.parse((await get(CampusProtocol.exercise)).text);
    final outer=doc.querySelector('#pAll > table > tbody');
    if(outer==null||outer.children.length<6) throw CampusAuthRequired();
    final rows=outer.children[5].querySelectorAll('table tr');
    if(rows.isEmpty) throw CampusAuthRequired();
    final counts=<CampusJson>[];
    for(final row in rows) {
      final cells=row.querySelectorAll('td');
      for(var i=0;i+1<cells.length;i+=2) {
        counts.add({'title':cells[i].text.trim().replaceFirst('：',''),'times':int.tryParse(cells[i+1].text.trim())});
      }
    }
    final scores=outer.children.length>=26?outer.children[25].querySelectorAll('table tr > td'):[];
    final records=<CampusJson>[];
    for(var i=0;i+5<scores.length;i+=6) {
      records.add({'title':scores[i+1].text.trim(),'result':scores[i+2].text.trim(),'single_score':scores[i+3].text.trim(),'comment':scores[i+4].text.trim()});
    }
    return {'counts':counts,'fitness_records':records};
  }
  Future<CampusJson> studentInfo() async {
    final text=(await get(CampusProtocol.ehall)).text;
    final raw=RegExp(r'window\.userInfoDSL\s*=\s*({[\s\S]*?})(?=\s*\n|$)',dotAll:true).firstMatch(text)?.group(1);
    if(raw==null) throw CampusAuthRequired();
    final user=jsonDecode(raw);
    if(user is! Map||user.isEmpty) throw CampusAuthRequired();
    return {'name':user['name'],'identity':user['identity'],'department':user['depart']};
  }
  Future<List<dynamic>> graduateGrades() async {
    final data=(await get(CampusProtocol.graduateGrades)).json;
    if(data['code']?.toString()!='0') throw CampusError('Graduate grade service rejected request');
    final rows=data['datas']?['jdjscjcx']?['rows'];
    if(rows is! List) throw CampusError('Graduate grades missing');
    return [for(final row in rows) {'course_name':row['KCMC'],'course_code':row['KCDM'],
      'credits':row['XF'],'course_type':row['KCLBMC'],'grade':row['CJ'],'grade_point':row['JDZ']}];
  }
  Future<List<dynamic>> graduateNotices(int page) async {
    if(page<1||page>50) throw CampusError('Invalid notice page');
    const base='https://gs.fudan.edu.cn';
    final doc=html.parse((await get('$base/tzgg/list'+(page==1?'':page.toString())+'.htm')).text);
    final rows=doc.querySelectorAll('.wp_article_list > li');
    if(rows.isEmpty&&doc.querySelector('.wp_article_list')==null) throw CampusError('Graduate notice list missing');
    return [for(final row in rows) if(row.querySelector('a')!=null) {
      'title':row.querySelector('a')!.text.trim(),
      'url':Uri.parse(base).resolve(row.querySelector('a')!.attributes['href']??'').toString(),
      'date':row.querySelector('.Article_PublishDate')?.text.trim()}];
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
