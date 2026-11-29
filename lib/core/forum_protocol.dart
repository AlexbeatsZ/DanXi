// SPDX-License-Identifier: GPL-3.0-or-later
// Shared request contract for the Flutter and headless clients.
class ForumProtocol {
  static const forumBase = 'https://forum.fduhole.com/api';
  static const authBase = 'https://auth.fduhole.com/api';

  static String createHolePath(int divisionId) => '/divisions/$divisionId/holes';
  static String createFloorPath(int holeId) => '/holes/$holeId/floors';
  static Map<String, dynamic> createHoleBody(String content,
          {List<dynamic>? tags}) =>
      {
        'content': content,
        'tags': tags == null || tags.isEmpty
            ? [{'tag_id': 0, 'temperature': 0, 'name': '默认'}]
            : tags,
      };
  static Map<String, dynamic> createFloorBody(String content) =>
      {'content': content};

  static const searchPath = '/floors/search';
  static Map<String, dynamic> searchQuery(String? search,
          {int? offset, int size = 20, bool accurate = false,
          DateTime? start, DateTime? end}) =>
      {
        'offset': offset,
        'search': search,
        'size': size,
        'accurate': accurate,
        if (start != null) 'start_time': start.millisecondsSinceEpoch ~/ 1000,
        if (end != null) 'end_time': end.millisecondsSinceEpoch ~/ 1000,
      };
}
