// SPDX-License-Identifier: GPL-3.0-or-later
// Shared Fudan JWGL endpoints and semester/course payload rules.
import 'dart:convert';

class CampusProtocol {
  static const jwgl = 'https://fdjwgl.fudan.edu.cn/student/for-std';
  static const timetable = '$jwgl/course-table';
  static String timetableData(String semester) =>
      '$timetable/semester/$semester/print-data';
  static String exams(String student) => '$jwgl/exam-arrange/info/$student';
  static String grades(String student, String semester) =>
      '$jwgl/grade/sheet/info/$student?semester=$semester';
  static String gpaIndex(String student) =>
      '$jwgl/grade/my-gpa/search-index/$student';
  static String gpa(String student, String grade, String dept) =>
      '$jwgl/grade/my-gpa/search?studentAssoc=$student&grade=$grade&departmentAssoc=$dept&majorAssoc=';
  static const cardLogin = 'https://ecard.fudan.edu.cn/epay';
  static const cardDetail = '$cardLogin/myepay/index';
  static const bus = 'https://zlapp.fudan.edu.cn/fudanbus/wap/default/lists';
  static const dining = 'https://my.fudan.edu.cn/simple_list/stqk';
  static const allGrades = 'https://my.fudan.edu.cn/data_tables/bks_xx_cj.json';
  static const cardInfo = 'https://my.fudan.edu.cn/data_tables/ykt_xx.json';
  static const electricityHistory = 'https://my.fudan.edu.cn/data_tables/ykt_xszsqyydqk.json';
  static const exercise = 'https://fdtyjw.fudan.edu.cn/sportScore/stScore.aspx';
  static const exerciseLogin = 'https://uis.fudan.edu.cn/authserver/login?service=http%3A%2F%2Ftac.fudan.edu.cn%2Fthirds%2Ftjb.act%3Fredir%3DsportScore';
  static const ehall = 'https://ehall.fudan.edu.cn/';
  static const ehallLogin = 'https://ehall.fudan.edu.cn/manage/common/login/index?redirect=https%3A%2F%2Fehall.fudan.edu.cn';
  static const graduateGrades = 'https://yzsfwapp.fudan.edu.cn/gsapp/sys/wdcjapp/modules/xscjcx/jdjscjcx.do';
  static const graduateLogin = 'https://yzsfwapp.fudan.edu.cn/gsapp/sys/wdcjapp/*default/index.do';
  static const campuses = ['邯郸','枫林','江湾','张江'];
  static const buildings = <String,List<String>>{
    '邯郸':['HGD','HGX','H2','H3','H4','H5','H6'],
    '枫林':['F1','F2'],'江湾':['JA','JB'],'张江':['Z2'],
  };
  static const dorm = 'https://zlapp.fudan.edu.cn/fudanelec/wap/default/info';

  static List<dynamic> semesterRows(String html) {
    final match = RegExp(r'var semesters = JSON\.parse\(([\s\S]*?)\);').firstMatch(html);
    if (match == null) throw const FormatException('Semester list not found');
    final rows = jsonDecode(match.group(1)!.replaceAll("'", '').replaceAll(r'\"', '"'));
    if (rows is! List || rows.isEmpty) throw const FormatException('Invalid semester list');
    return rows;
  }

  static List<int> mondayWeeks(dynamic activity) =>
      List<int>.from(activity['weekIndexes']).map(
        (week) => activity['weekday'] == DateTime.sunday ? week - 1 : week,
      ).toList();
}
