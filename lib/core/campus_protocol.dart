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
