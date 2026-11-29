// SPDX-License-Identifier: GPL-3.0-or-later
import 'dart:convert';
import 'dart:io';
import '../bin/server.dart';

void check(bool pass,String message) {
  if (!pass) throw StateError(message);
}
Future<void> main() async {
  final temp=Directory.systemTemp.createTempSync('danxi-test-');
  final mock=await HttpServer.bind(InternetAddress.loopbackIPv4,0);
  var writes=0, refreshes=0;
  String? submitted;
  mock.listen((r) async {
    final response=r.response;
    response.headers.contentType=ContentType.json;
    if(r.uri.path=='/auth/login') {
      response.write(jsonEncode({'access':'expired','refresh':'refresh'}));
    } else if(r.uri.path=='/auth/refresh') {
      refreshes++;
      check(r.headers.value('authorization')=='Bearer refresh','refresh header');
      response.write(jsonEncode({'access':'fresh','refresh':'refresh2'}));
    } else if(r.headers.value('authorization')!='Bearer fresh') {
      response.statusCode=401;
    } else if(r.method=='POST') {
      writes++;
      submitted=await utf8.decoder.bind(r).join();
      response.statusCode=201;
      response.write(jsonEncode({'id':42}));
    } else {
      response.write(jsonEncode({'path':r.uri.path,'query':r.uri.queryParameters}));
    }
    await response.close();
  });
  final base='http://127.0.0.1:${mock.port}';
  final f=ForumClient(temp,forumBase:'$base/forum',authBase:'$base/auth');
  try {
    await f.login('mock@example.invalid','mock-password');
    check(f.session!['access']=='expired','login persistence');
    final data=await callTool(f,'forum_search',{'query':'考试','size':10},false);
    check(refreshes==1,'refresh once');
    check(data['query']['search']=='考试','search query');
    final args=<String,dynamic>{'hole_id':42,'content':'mock reply','idempotency_key':'test_reply_key_123'};
    try {
      await callTool(f,'forum_reply',args,false);
      throw StateError('read token wrote');
    } on ServiceError catch(e) {check(e.message.contains('Write access'),'write rejection');}
    final a=await callTool(f,'forum_reply',args,true);
    check(a['submitted']==true && writes==1,'reply submitted');
    check(jsonDecode(submitted!)['content']=='mock reply','reply body');
    final restarted=ForumClient(temp,forumBase:'$base/forum',authBase:'$base/auth');
    try {
      final b=await callTool(restarted,'forum_reply',args,true);
      check(b['submitted']==true && writes==1,'restart duplicate prevented');
      try {
        await callTool(restarted,'forum_reply',{...args,'content':'different'},true);
        throw StateError('conflicting idempotency key accepted');
      } on ServiceError catch(e) {check(e.message.contains('different content'),'conflicting key rejected');}
    } finally {restarted.http.close(force:true);}
    await callTool(f,'forum_create_post',{'division_id':1,'content':'mock post','idempotency_key':'test_post_key_123'},true);
    check(writes==2,'post submitted');
    check(jsonDecode(submitted!)['tags'][0]['name']=='默认','default tag');
    final list=await rpc(f,{'jsonrpc':'2.0','id':1,'method':'tools/list'},false);
    check((list!['result']['tools'] as List).length==20,'read-only tool list');
    print('PASS forum login, refresh, search, read-only scope, reply, post, restart idempotency, tools/list');
  } finally {
    f.http.close(force:true);
    await mock.close(force:true);
    temp.deleteSync(recursive:true);
  }
}
