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
foreach(['perms','job','seen','scope'] as $c){try{$db->exec("ALTER TABLE users ADD $c TEXT");}catch(Exception $e){}}
const SECS=['mall','unit','person','contract','payment','expense','maint','map','report'];
function inScope($sc,$k,$x,$units){
  $m=$sc['malls']??[];$f=$sc['floor']??'';if($k==='person')return true;
  if($k==='contract'||$k==='payment')$x=$units[$x['unit']??'']??[];
  $mall=(string)($k==='mall'?($x['id']??''):($x['mall']??''));
  if($m&&!in_array($mall,$m,true))return false;
  return !$f||!in_array($k,['unit','contract','payment'],true)||($x['floor']??'')===$f;
}
function template($role){
  if($role==='مدير مجمع'){$p=[];foreach(SECS as $k)$p[$k]=['view'=>'a','create'=>'a','edit'=>'a','delete'=>'a'];return $p;}
  $own=['موظف عقارات'=>['mall','unit','person','contract'],'محاسبة'=>['payment','expense'],'صيانة'=>['maint']][$role]??[];
  $p=[];foreach(SECS as $k){$m=in_array($k,$own,true);$p[$k]=['view'=>'a','create'=>$m?'a':'d','edit'=>$m?'p':'d','delete'=>$m?'p':'d'];}return $p;
}
function entry($u,$sec,$op,$old,$neu,$res='منفذة'){return ['at'=>(new DateTime('now',new DateTimeZone('Asia/Baghdad')))->format('Y-m-d H:i'),'user'=>$u,'sec'=>$sec,'op'=>$op,'old'=>$old,'neu'=>$neu,'res'=>$res];}
function record($e){global $db;$db->exec('BEGIN IMMEDIATE');$d=json_decode(q('SELECT doc FROM state WHERE id=1')->fetchColumn(),true)?:[];$d['audit']=array_slice(array_merge([$e],$d['audit']??[]),0,5000);q('UPDATE state SET doc=? WHERE id=1',[json_encode($d,JSON_UNESCAPED_UNICODE)]);$db->exec('COMMIT');}
$in=json_decode(file_get_contents('php://input'),true); if(!is_array($in)) fail('طلب فارغ أو أكبر من حد الاستضافة');
$a=$in['a']??''; $roles=['مدير رئيسي','مدير','مدير مجمع','موظف عقارات','محاسبة','صيانة','مشاهد'];
$empty=!q('SELECT COUNT(*) FROM users')->fetchColumn();
function addUser($n,$p,$r){if(mb_strlen($n)<3||strlen($p)<8) fail('الاسم 3 أحرف وكلمة المرور 8 على الأقل');q('INSERT OR REPLACE INTO users(name,pass,role) VALUES(?,?,?)',[$n,password_hash($p,PASSWORD_DEFAULT),$r]);}
if($a==='login'){
  $n=trim($in['name']??'');$p=$in['pass']??'';
  if($empty) addUser($n,$p,$roles[0]);
  $u=q('SELECT * FROM users WHERE name=?',[$n])->fetch();
  if($u&&$u['lock']>time()) fail('الحساب مقفل مؤقتاً، حاول بعد 15 دقيقة',429);
  if(!$u||!password_verify($p,$u['pass'])){sleep(1);if($u)q('UPDATE users SET fails=fails+1,lock=CASE WHEN fails>=4 THEN ? ELSE 0 END WHERE name=?',[time()+900,$n]);fail('بيانات الدخول غير صحيحة',401);}
  q('UPDATE users SET fails=0,lock=0 WHERE name=?',[$n]);session_regenerate_id(true);$_SESSION['u']=$n;q('UPDATE users SET seen=? WHERE name=?',[entry('','','','','')['at'],$n]);record(entry($n,'الحساب','دخول',null,null));
}
$me=q('SELECT name,role,perms,scope FROM users WHERE name=?',[$_SESSION['u']??''])->fetch(PDO::FETCH_ASSOC);
if(!$me) out(['error'=>'سجّل الدخول','setup'=>$empty],401);
$perms=json_decode($me['perms']??'',true)?:template($me['role']);$mgr=$me['role']==='مدير مجمع';$sc=json_decode($me['scope']??'',true)?:[];$me['scope']=$sc;
foreach(['edit','delete'] as $o)if(!$mgr&&($perms['person'][$o]??'')==='a')$perms['person'][$o]='p';
$me['perms']=$perms;
if($a==='logout'){record(entry($me['name'],'الحساب','خروج',null,null));session_destroy();out([]);}
$boss=array_search($me['role'],$roles)<2;
if($a==='users'){
  if(!$boss) fail('غير مسموح',403);
  $n=trim($in['name']??'');
  if($n!==''){
    $t=q('SELECT role FROM users WHERE name=?',[$n])->fetchColumn();
    $self=$n===$me['name'];$role=$self?$me['role']:($in['role']??'');
    if($me['role']!==$roles[0]&&($t===$roles[0]||$role===$roles[0])) fail('للمدير الرئيسي فقط',403);
    if(!empty($in['remove'])){if($self) fail('لا يمكن حذف حسابك');q('DELETE FROM users WHERE name=?',[$n]);record(entry($me['name'],'الموظفون','حذف',$n,null));}
    else{
      if(!empty($in['isNew'])&&$t!==false) fail('الاسم مستخدم');
      if(!in_array($role,$roles,true)) fail('دور غير معروف');
      $pass=$in['pass']??'';
      if($t===false) addUser($n,$pass,$role);
      elseif($pass!==''){if(strlen($pass)<8) fail('كلمة المرور 8 على الأقل');q('UPDATE users SET pass=?,fails=0,lock=0 WHERE name=?',[password_hash($pass,PASSWORD_DEFAULT),$n]);}
      $p=[];foreach(SECS as $k)foreach(['view','create','edit','delete'] as $o){$v=$in['perms'][$k][$o]??'d';$p[$k][$o]=in_array($v,['a','p','d'],true)?$v:'d';}
      $s=['malls'=>array_values(array_filter((array)($in['scope']['malls']??[]),'is_string')),'floor'=>in_array($in['scope']['floor']??'',['A','B','C','R','F','H'],true)?$in['scope']['floor']:''];
      if($role==='مدير مجمع'&&!$s['malls']) fail('حدد مجمعاً لمدير المجمع');
      q('UPDATE users SET role=?,job=?,perms=?,scope=? WHERE name=?',[$role,(string)($in['job']??''),json_encode($p),json_encode($s),$n]);
      record(entry($me['name'],'الموظفون','حفظ صلاحيات',null,$n));
    }
  }
  $list=q('SELECT name,role,job,seen,perms,scope FROM users')->fetchAll(PDO::FETCH_ASSOC);
  foreach($list as &$u)$u['perms']=json_decode($u['perms']??'',true)?:template($u['role']);foreach($list as &$u)if(is_string($u['scope']??null))$u['scope']=json_decode($u['scope'],true);unset($u);
  $tpl=[];foreach($roles as $x)$tpl[$x]=template($x);
  out(['users'=>$list,'templates'=>$tpl]);
}
$db->exec('BEGIN IMMEDIATE');
$row=q('SELECT ver,doc FROM state WHERE id=1')->fetch();
$old=json_decode($row['doc'],true)?:[]; $ver=(int)$row['ver'];
function safe($x){foreach($x as $k=>$v){if(($k==='id'||$k==='target')&&!(is_string($v)&&preg_match('/^[\w-]+$/D',$v))) fail('معرّف غير صالح');if(is_array($v))safe($v);}}
if($a==='save'){
  if(($in['ver']??-1)!==$ver) fail('عدّل مستخدم آخر البيانات',409);
  $new=$in['doc']??null; if(!is_array($new)) fail('بيانات ناقصة'); safe($new);
  $res=$old;$log=[];$may=fn($k,$o)=>$boss||($perms[$k][$o]??'d')==='a';
  $units=array_column($old['unit']??[],null,'id')+array_column($new['unit']??[],null,'id');
  $vis=fn($k,$x)=>$boss||inScope($sc,$k,$x,$units);
  foreach(['mall','unit','person','contract','payment','expense','maint'] as $k){
    if(!$may($k,'view')) continue;
    $all=array_column($old[$k]??[],null,'id');$o=array_filter($all,fn($x)=>$vis($k,$x));$out=array_diff_key($all,$o);$n=array_column($new[$k]??[],null,'id');
    foreach($n as $id=>$x)if(isset($out[$id])||!$vis($k,$x)) fail('خارج نطاق صلاحيتك',403);
    foreach($n as $id=>$x){$op=!isset($o[$id])?'create':($o[$id]!=$x?'edit':'');if(!$op)continue;if(!$may($k,$op)) fail('ليست لديك صلاحية',403);if(!$boss&&!$mgr&&$k==='unit'&&$op==='edit'&&(($o[$id]['owner']??'')!==($x['owner']??'')||($o[$id]['tenant']??'')!==($x['tenant']??''))) fail('تغيير المالك أو المستأجر يحتاج موافقة الإدارة',403);$log[]=entry($me['name'],$k,$op,$o[$id]??null,$x);}
    foreach($o as $id=>$x){if(isset($n[$id]))continue;if(!$may($k,'delete')) fail('ليست لديك صلاحية',403);
      $f=['mall'=>'mall','unit'=>'unit'][$k]??null;
      if($f)foreach(['unit','contract','payment','expense','maint'] as $c)if(in_array((string)$id,array_column($old[$c]??[],$f),true)) fail('توجد سجلات مرتبطة به');
      $log[]=entry($me['name'],$k,'delete',$x,null);}
    $res[$k]=array_merge(array_values($out),array_values($n));
  }
  if($may('map','view')&&($new['map']??[])!=($old['map']??[])){if(!$may('map','edit')) fail('ليست لديك صلاحية',403);$mine=fn($key)=>$boss||inScope($sc,'unit',['mall'=>substr($key,0,-1),'floor'=>substr($key,-1)],[]);
    foreach($new['map']??[] as $key=>$v){if(!$mine((string)$key)) fail('خارج نطاق صلاحيتك',403);$res['map'][$key]=$v;}$log[]=entry($me['name'],'map','edit',null,'مخطط');}
  $known=array_column($old['approval']??[],null,'id');
  foreach($new['approval']??[] as $x){
    $was=$known[$x['id']??'']??null;
    if($boss){if(!$was||$was!=$x)$log[]=entry($me['name'],$x['sec'],$x['op'],null,$x['val']??null,$x['state']);continue;}
    if($was&&$mgr&&$was!=$x){
      $t=array_column($old[$was['sec']]??[],null,'id')[$was['target']]??($was['val']??[]);
      $same=$x;$same['state']=$was['state'];unset($same['note']);
      if($was['state']!=='معلّق'||$same!=$was||!$vis($was['sec'],$t)||!in_array($x['state'],['مقبول','مرفوض'],true)) fail('غير مسموح',403);
      foreach($res['approval'] as &$y)if($y['id']===$x['id'])$y=$x;unset($y);
      $log[]=entry($me['name'],$x['sec'],$x['op'],null,$x['val']??null,$x['state']);continue;}
    if($was) continue;
    if(!in_array($x['sec']??'',SECS,true)||!in_array($x['op']??'',['create','edit','delete'],true)||(($perms[$x['sec']][$x['op']]??'d')!=='p'&&!($x['sec']==='unit'&&$x['op']==='edit'&&($perms['unit']['edit']??'')==='a'))||($x['state']??'')!=='معلّق'||isset($x['note'])) fail('طلب غير صالح',403);
    $x['by']=$me['name'];$res['approval'][]=$x;$log[]=entry($me['name'],$x['sec'],$x['op'],null,$x['val']??null,'بانتظار الموافقة');
  }
  if($boss)$res['approval']=$new['approval']??[];
  if(count($log)>50)$log=[entry($me['name'],'النظام','تغيير جماعي',null,count($log))];
  $res['audit']=array_slice(array_merge($log,$old['audit']??[]),0,5000);$new=$res;
  q('UPDATE state SET ver=?,doc=? WHERE id=1',[++$ver,json_encode($new,JSON_UNESCAPED_UNICODE)]);
  $old=$new;
}
$db->exec('COMMIT');
if(!$boss){
  $units=array_column($old['unit']??[],null,'id');$appr=[];
  if($mgr)foreach($old['approval']??[] as $x){$t=array_column($old[$x['sec']]??[],null,'id')[$x['target']]??($x['val']??[]);if(inScope($sc,$x['sec'],$t,$units))$appr[]=$x;}
  foreach(['mall','unit','contract','payment','expense','maint'] as $k)$old[$k]=array_values(array_filter($old[$k]??[],fn($x)=>inScope($sc,$k,$x,$units)));
  $old['map']=array_filter($old['map']??[],fn($key)=>inScope($sc,'unit',['mall'=>substr((string)$key,0,-1),'floor'=>substr((string)$key,-1)],[]),ARRAY_FILTER_USE_KEY);
  $can=fn($k)=>($perms[$k]['view']??'d')==='a';
  $keep=['mall'=>['id','name'],'unit'=>['id','num','mall','floor']];
  foreach(['mall','unit','person','contract','payment','expense','maint'] as $k){
    if($can($k)||($k==='unit'&&$can('map'))) continue;
    $old[$k]=isset($keep[$k])?array_map(fn($x)=>array_intersect_key($x,array_flip($keep[$k])),$old[$k]??[]):[];
  }
  if(!$can('map'))$old['map']=[];
  $old['audit']=[];$old['approval']=$appr;$old['staff']=[];
}
out(['me'=>$me,'ver'=>$ver,'doc'=>(object)$old]);
