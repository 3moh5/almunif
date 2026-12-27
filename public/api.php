<?php
ini_set('display_errors','0');
session_set_cookie_params(['httponly'=>true,'samesite'=>'Strict','secure'=>($_SERVER['HTTP_X_FORWARDED_PROTO']??'')==='https'||!empty($_SERVER['HTTPS'])]);
session_start();
header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store');
function out($d,$c=200){http_response_code($c);echo json_encode($d,JSON_UNESCAPED_UNICODE);exit;}
function fail($m,$c=400){out(['error'=>$m],$c);}
if(($_SERVER['HTTP_X_APP']??'')!=='mall') fail('طلب مرفوض',403);
$dir=getenv('RAILWAY_VOLUME_MOUNT_PATH');
if(!$dir){if(getenv('RAILWAY_ENVIRONMENT_ID')) fail('أضف Volume للخدمة في Railway أولاً، وإلا ستضيع البيانات');$dir=dirname(__DIR__);}
$db=new PDO('sqlite:'.$dir.'/mall.sqlite');$db->exec('PRAGMA busy_timeout=5000');
$db->setAttribute(PDO::ATTR_ERRMODE,PDO::ERRMODE_EXCEPTION);
$db->exec('CREATE TABLE IF NOT EXISTS users(name TEXT PRIMARY KEY,pass TEXT,role TEXT,fails INT DEFAULT 0,lock INT DEFAULT 0);CREATE TABLE IF NOT EXISTS state(id INT PRIMARY KEY,ver INT,doc TEXT);INSERT OR IGNORE INTO state VALUES(1,0,\'{}\')');
function q($s,$p=[]){global $db;$x=$db->prepare($s);$x->execute($p);return $x;}
$in=json_decode(file_get_contents('php://input'),true); if(!is_array($in)) fail('طلب فارغ أو أكبر من حد الاستضافة');
$a=$in['a']??''; $roles=['مدير رئيسي','مدير','موظف عقارات','محاسبة','صيانة','مشاهد'];
$empty=!q('SELECT COUNT(*) FROM users')->fetchColumn();
function addUser($n,$p,$r){if(mb_strlen($n)<3||strlen($p)<8) fail('الاسم 3 أحرف وكلمة المرور 8 على الأقل');q('REPLACE INTO users(name,pass,role) VALUES(?,?,?)',[$n,password_hash($p,PASSWORD_DEFAULT),$r]);}
if($a==='login'){
  $n=trim($in['name']??'');$p=$in['pass']??'';
  if($empty) addUser($n,$p,$roles[0]);
  $u=q('SELECT * FROM users WHERE name=?',[$n])->fetch();
  if($u&&$u['lock']>time()) fail('الحساب مقفل مؤقتاً، حاول بعد 15 دقيقة',429);
  if(!$u||!password_verify($p,$u['pass'])){sleep(1);if($u)q('UPDATE users SET fails=fails+1,lock=CASE WHEN fails>=4 THEN ? ELSE 0 END WHERE name=?',[time()+900,$n]);fail('بيانات الدخول غير صحيحة',401);}
  q('UPDATE users SET fails=0,lock=0 WHERE name=?',[$n]);session_regenerate_id(true);$_SESSION['u']=$n;
}
$me=q('SELECT name,role FROM users WHERE name=?',[$_SESSION['u']??''])->fetch(PDO::FETCH_ASSOC);
if(!$me) out(['error'=>'سجّل الدخول','setup'=>$empty],401);
if($a==='logout'){session_destroy();out([]);}
$boss=array_search($me['role'],$roles)<2;
if($a==='users'){
  if(!$boss) fail('غير مسموح',403);
  $n=trim($in['name']??'');
  if($n!==''){
    if($n===$me['name']) fail('لا يمكن تعديل حسابك من هنا');
    $t=q('SELECT role FROM users WHERE name=?',[$n])->fetchColumn();
    if($me['role']!==$roles[0]&&($t===$roles[0]||($in['role']??'')===$roles[0])) fail('للمدير الرئيسي فقط',403);
    if(($in['pass']??'')==='') q('DELETE FROM users WHERE name=?',[$n]);
    else {if(!in_array($in['role'],$roles,true)) fail('دور غير معروف');addUser($n,$in['pass'],$in['role']);}
  }
  out(['users'=>q('SELECT name,role FROM users')->fetchAll(PDO::FETCH_ASSOC)]);
}
$db->exec('BEGIN IMMEDIATE');
$row=q('SELECT ver,doc FROM state WHERE id=1')->fetch();
$old=json_decode($row['doc'],true)?:[]; $ver=(int)$row['ver'];
function safe($x){foreach($x as $k=>$v){if(($k==='id'||$k==='target')&&!(is_string($v)&&preg_match('/^[\w-]+$/D',$v))) fail('معرّف غير صالح');if(is_array($v))safe($v);}}
if($a==='save'){
  if(($in['ver']??-1)!==$ver) fail('عدّل مستخدم آخر البيانات',409);
  $new=$in['doc']??null; if(!is_array($new)) fail('بيانات ناقصة'); safe($new);
  if(!$boss){
    $own=['موظف عقارات'=>['mall','unit','contract','person'],'محاسبة'=>['payment','expense'],'صيانة'=>['maint']][$me['role']]??[];
    $res=$old;
    foreach(['mall','unit','contract','payment','expense','maint','person','map'] as $k){
      $o=$old[$k]??[];$n=$new[$k]??[];
      if($n===$o) continue;
      if(!in_array($k,$own,true)||array_slice($n,0,count($o))!==$o) fail('ليست لديك صلاحية لهذا التغيير',403);
      $res[$k]=$n;
    }
    foreach($new['approval']??[] as $x){
      if(!in_array($x['sec']??'',['mall','unit','contract','payment','expense','maint','person'],true)||!in_array($x['op']??'',['edit','delete'],true)||($x['state']??'')!=='معلّق'||isset($x['note'])) fail('طلب غير صالح');
      $x['by']=$me['name'];$res['approval'][]=$x;
    }
    $log=$new['audit']??[];foreach($log as &$l)$l['user']=$me['name'];unset($l);
    $res['audit']=array_merge($log,$old['audit']??[]);
    $new=$res;
  }
  q('UPDATE state SET ver=?,doc=? WHERE id=1',[++$ver,json_encode($new,JSON_UNESCAPED_UNICODE)]);
  $old=$new;
}
$db->exec('COMMIT');
if(!$boss){$old['audit']=[];$old['approval']=[];$old['staff']=[];}
out(['me'=>$me,'ver'=>$ver,'doc'=>(object)$old]);
