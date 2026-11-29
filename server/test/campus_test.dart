// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:io';
import '../bin/campus.dart';
import '../../lib/core/campus_protocol.dart';

void check(bool condition, String message) {
  if (!condition) throw StateError(message);
}
class MockCampus extends CampusTransport {
  MockCampus(super.directory);
  @override
  Future<CampusResponse> request(String url,{String method='GET',CampusJson? body,bool form=false,Map<String,String>? headers,bool anonymousRoom=false}) async {
    final uri=Uri.parse(url);
    String result;
    if(url==CampusProtocol.timetable) {
      result='<script>var semesters = JSON.parse(\'[{"id":505,"name":"2025-2026学年2学期","startDate":"2026-03-01","endDate":"2026-07-04"}]\');</script><select id="allSemesters"><option value="505">current</option></select>';
    } else if(url==CampusProtocol.timetableData('505')) {
      result=jsonEncode({'studentTableVms':[{'id':42,'activities':[{'lessonCode':'CHEM1','courseName':'量子化学','room':'H2105','teachers':['Teacher'],'weekday':7,'startUnit':1,'endUnit':2,'weekIndexes':[2,3]}]}]});
    } else if(url==CampusProtocol.exams('42')) {
      result='<table class="exam-table"><tbody><tr data-finished="false"><td><div class="time">2026-06-01 08:30~10:30</div><span>邯郸</span><span>六教</span><span>H6506</span></td><td><div><span>量子化学</span><span>CHEM1</span><span>（闭卷）</span></div><div><span class="tag-span">期末</span></div></td><td>带学生证</td><td>未结束</td></tr><tr data-finished="true"><td>finished</td><td></td><td></td><td></td></tr></tbody></table>';
    } else if(url==CampusProtocol.grades('42','505')) {
      result=jsonEncode({'semesterId2studentGrades':{'505':[{'lessonCode':'CHEM1','courseName':'量子化学','gaGrade':'A','gp':4}]}});
    } else if(url==CampusProtocol.gpaIndex('42')) {
      result='<input name="grade" value="2023"><input name="departmentAssoc" value="10">';
    } else if(url==CampusProtocol.gpa('42','2023','10')) {
      result=jsonEncode({'data':[{'code':'12345678901','gpa':3.9,'credit':100,'ranking':2},{'code':'99999999999','name':'Other student','gpa':4.0,'ranking':1}]});
    } else if(url==CampusProtocol.cardLogin) {
      result='ok';
    } else if(url==CampusProtocol.cardDetail) {
      result='<div class="payway-box-bottom-item"><p>25.00</p></div>';
    } else if(url=='https://ecard.fudan.edu.cn/epay/consume/index') {
      result='<meta name="_csrf" content="mock-csrf">';
    } else if(url=='https://ecard.fudan.edu.cn/epay/consume/query') {
      check(method=='POST'&&body?['_csrf']=='mock-csrf'&&form,'transaction form');
      result='<![CDATA[<table><tbody><tr><td><span>2026.11.29</span><span>12:00</span></td><td><span>消费</span></td><td>食堂</td><td>-12.00</td></tr></tbody></table>]]></b>/1页';
    } else if(url=='https://mlibrary.fudan.edu.cn/api/common/h5/getspaceseat') {
      result='{"data":[{"campusName":"邯郸","inNum":"100"}]}';
    } else if(url==CampusProtocol.dorm) {
      result='{"d":{"fj_surplus":12.5,"fj_used":40,"fj_update_time":"2026-11-29"}}';
    } else {
      throw StateError('Unexpected mock URL: $url');
    }
    return CampusResponse(uri,200,result);
  }
}
Future<void> main() async {
  final dir=Directory.systemTemp.createTempSync('danxi-campus-test-');
  try {
    final transport=MockCampus(dir);
    final c=CampusClient(transport);
    await c.login('12345678901','unused');
    final semesters=await c.semesters();
    check(semesters['default_semester_id']=='505','default semester');
    check(semesters['semesters'][0]['monday_start_date']=='2026-03-02','semester Monday start');
    final timetable=await c.timetable(null);
    check(timetable['courses'][0]['weeks'].join(',')=='1,2','Sunday week correction');
    check((await c.exams()).length==1,'upcoming only');
    check((await c.grades(null))['grades'][0]['grade']=='A','grades');
    final gpa=await c.gpa();
    check(gpa['gpa']==3.9&&gpa['rank']==2&&!gpa.containsKey('code'),'own GPA only');
    check((await c.cardBalance())['balance_display']=='25.00','card');
    final tx=await c.cardTransactions(7,2);
    check(tx['complete']==true&&tx['transactions'][0]['payment']=='-12.00','transaction parsing');
    check((await c.libraryOccupancy())[0]['in_number']=='100','library occupancy');
    final rooms=CampusClient.parseRooms('{"status":[{"id":"1","room":"H101"}]}','"c1"><td>50</td><td style="background-color:red">上课</td><td style="background-color:green"></td><td style="background-color:green"></td>innerHTML');
    check(rooms.length==1&&rooms[0]['busy_by_slot'].join(',')=='true,false','classroom parsing');
    check((await c.dorm())['available']==12.5,'electricity');
    check(CampusTransport.allowed(Uri.parse('https://id.fudan.edu.cn/auth')),'allowed host');
    check(!CampusTransport.allowed(Uri.parse('https://fudan.edu.cn.evil.example/')),'external host denied');
    check(!CampusTransport.allowed(Uri.parse('http://id.fudan.edu.cn/')),'HTTP denied');
    transport.importCookies('# Netscape HTTP Cookie File\n.fudan.edu.cn\tTRUE\t/\tTRUE\t0\tmock\tmock-value\n');
    check(c.hasSession,'cookie import');
    try {
      transport.importCookies('.evil.example\tTRUE\t/\tTRUE\t0\tmock\tmock-value\n');
      throw StateError('External cookie accepted');
    } on CampusError {check(c.hasSession,'previous cookie retained');}
    print('PASS campus semester, timetable, exams, grades, own GPA, card, dorm, cookie import and host allowlist');
  } finally {dir.deleteSync(recursive:true);}
}
