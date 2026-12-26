import pg from 'pg';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import crypto from 'node:crypto';

const {Pool}=pg;
let pool;
function db(){if(!process.env.DATABASE_URL)throw new Error('DATABASE_URL is not configured');if(!pool)pool=new Pool({connectionString:process.env.DATABASE_URL,ssl:process.env.DATABASE_URL.includes('localhost')?false:{rejectUnauthorized:false},max:3,idleTimeoutMillis:10000});return pool}
const json=(statusCode,data,headers={})=>({statusCode,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...headers},body:JSON.stringify(data)});
const cookie=(name,value,opts='')=>name+'='+value+'; Path=/; SameSite=Strict; '+opts;
const clearCookies=[cookie('cv_session','','HttpOnly; Max-Age=0'),cookie('cv_csrf','','Max-Age=0')];
function cookies(event){return Object.fromEntries((event.headers.cookie||'').split(';').filter(Boolean).map(x=>{const i=x.indexOf('=');return [x.slice(0,i).trim(),decodeURIComponent(x.slice(i+1).trim())]}))}
function body(event){try{return JSON.parse(event.body||'{}')}catch{return {}}}
function ip(event){return (event.headers['x-nf-client-connection-ip']||event.headers['x-forwarded-for']||'').split(',')[0].trim()||null}
function route(event){return (event.path||'').replace(/^.*\/api\/?/,'').replace(/^\/.netlify\/functions\/api\/?/,'').replace(/^\/+|\/+$/g,'')}
function cookieSecure(){return process.env.COOKIE_SECURE==='false'?'':'Secure;'}
async function authenticate(event,roles=[]){const token=cookies(event).cv_session;if(!token||!process.env.JWT_SECRET)throw Object.assign(Error('Authentication required'),{status:401});let p;try{p=jwt.verify(token,process.env.JWT_SECRET,{issuer:'brocyclonearea'})}catch{throw Object.assign(Error('Session expired'),{status:401})}const r=await db().query('SELECT id,name,email,role,status FROM admins WHERE id=$1',[p.sub]);const user=r.rows[0];if(!user||user.status!=='active')throw Object.assign(Error('Account unavailable'),{status:401});if(roles.length&&!roles.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});if(!['GET','HEAD','OPTIONS'].includes(event.httpMethod)){const csrf=cookies(event).cv_csrf;if(!csrf||csrf!==event.headers['x-csrf-token'])throw Object.assign(Error('Invalid CSRF token'),{status:403})}return user}
const elevated=['owner','admin'];
async function audit(user,action,targetType=null,targetId=null,details={},event=null){await db().query('INSERT INTO activity_logs(actor_id,actor_email,action,target_type,target_id,details,ip_address) VALUES($1,$2,$3,$4,$5,$6,$7)',[user?.id||null,user?.email||null,action,targetType,targetId,JSON.stringify(details),event?ip(event):null])}
export async function handler(event){
 const method=event.httpMethod,path=route(event),data=body(event),secure=cookieSecure();
 try{
  if(method==='OPTIONS')return json(204,{});
  if(path==='setup'&&method==='POST'){
   if(!process.env.BOOTSTRAP_KEY||data.bootstrapKey!==process.env.BOOTSTRAP_KEY)throw Object.assign(Error('Invalid setup key'),{status:403});
   if(!data.name||!/^\S+@\S+\.\S+$/.test(data.email||'')||(data.password||'').length<12)throw Object.assign(Error('Name, valid email and password (12+ characters) are required'),{status:400});
   const client=await db().connect();try{const count=await client.query('SELECT COUNT(*)::int AS n FROM admins');if(count.rows[0].n>0)throw Object.assign(Error('Initial setup is already complete'),{status:409});const hash=await bcrypt.hash(data.password,12);const r=await client.query("INSERT INTO admins(name,email,password_hash,role) VALUES($1,lower($2),$3,'owner') RETURNING id,name,email,role,status",[data.name,data.email,hash]);await client.query('INSERT INTO activity_logs(actor_id,actor_email,action) VALUES($1,$2,$3)',[r.rows[0].id,r.rows[0].email,'admin.bootstrap']);return json(201,{user:r.rows[0]})}finally{client.release()}
  }
  if(path==='login'&&method==='POST'){
   if(!process.env.JWT_SECRET)throw Error('JWT_SECRET is not configured');
   const email=String(data.email||'').toLowerCase().trim();const throttle=await db().query("SELECT COUNT(*)::int AS n FROM activity_logs WHERE action='auth.login_failed' AND created_at>NOW()-INTERVAL '15 minutes' AND (actor_email=$1 OR ip_address=$2::inet)",[email,ip(event)]);if(throttle.rows[0].n>=8)throw Object.assign(Error('Too many failed sign-in attempts. Try again in 15 minutes.'),{status:429});const r=await db().query('SELECT * FROM admins WHERE email=$1',[email]),u=r.rows[0];
   if(!u||u.status!=='active'||!await bcrypt.compare(String(data.password||''),u.password_hash)){await db().query('INSERT INTO activity_logs(actor_email,action,ip_address) VALUES($1,$2,$3)',[email,'auth.login_failed',ip(event)]);throw Object.assign(Error('Invalid email or password'),{status:401})}
   await db().query('UPDATE admins SET last_login_at=NOW(),updated_at=NOW() WHERE id=$1',[u.id]);await audit(u,'auth.login',null,null,{},event);
   const token=jwt.sign({sub:u.id},process.env.JWT_SECRET,{expiresIn:'8h',issuer:'brocyclonearea'}),csrf=crypto.randomBytes(24).toString('hex');
   return json(200,{user:{id:u.id,name:u.name,email:u.email,role:u.role}},{'Set-Cookie':[cookie('cv_session',token,'HttpOnly; Max-Age=28800; '+secure),cookie('cv_csrf',csrf,'Max-Age=28800; '+secure)]})
  }
  if(path==='logout'&&method==='POST')return json(200,{ok:true},{'Set-Cookie':clearCookies});
  if(path==='me'&&method==='GET'){const user=await authenticate(event);return json(200,{user})}
  const user=await authenticate(event);
  if(path==='dashboard'&&method==='GET'){
   const q=db();const results=await Promise.all([
    q.query('SELECT COUNT(*)::int n FROM admins'),
    q.query('SELECT COUNT(*)::int n FROM devices'),
    q.query("SELECT COUNT(*)::int n FROM devices WHERE status='active'"),
    q.query('SELECT COUNT(*)::int n FROM notifications'),
    q.query('SELECT action,actor_email,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 6'),
    q.query("SELECT to_char(d.day,'Mon DD') AS day,COALESCE(a.c,0)::int AS count FROM generate_series(current_date-6,current_date,interval '1 day') AS d(day) LEFT JOIN (SELECT date_trunc('day',created_at)::date AS day,COUNT(*) AS c FROM activity_logs WHERE created_at>=current_date-6 GROUP BY 1) a ON a.day=d.day ORDER BY d.day")
   ]);
   return json(200,{stats:{admins:results[0].rows[0].n,devices:results[1].rows[0].n,activeDevices:results[2].rows[0].n,notifications:results[3].rows[0].n},recentActivity:results[4].rows,activityByDay:results[5].rows})
  }
  if(path==='admins'&&method==='GET'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const r=await db().query('SELECT id,name,email,role,status,last_login_at,created_at FROM admins ORDER BY created_at DESC');return json(200,{items:r.rows})}
  if(path==='admins'&&method==='POST'){
   if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});
   if(!data.name||!/^\S+@\S+\.\S+$/.test(data.email||'')||(data.password||'').length<12)throw Object.assign(Error('Valid name, email and password (12+ characters) are required'),{status:400});
   const hash=await bcrypt.hash(data.password,12),role=['admin','support','viewer'].includes(data.role)?data.role:'viewer';
   const r=await db().query('INSERT INTO admins(name,email,password_hash,role) VALUES($1,lower($2),$3,$4) RETURNING id,name,email,role,status,last_login_at,created_at',[data.name,data.email,hash,role]);
   await audit(user,'admin.created','admin',r.rows[0].id,{},event);return json(201,{item:r.rows[0]})
  }
  const adminMatch=path.match(/^admins\/([\w-]+)$/);
  if(adminMatch&&method==='PATCH'){
   if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const id=adminMatch[1];
   if(id===user.id&&data.status==='toggle')throw Object.assign(Error('You cannot suspend your own account'),{status:400});
   if(data.status==='toggle'){const r=await db().query("UPDATE admins SET status=CASE WHEN status='active' THEN 'suspended' ELSE 'active' END,updated_at=NOW() WHERE id=$1 RETURNING id,status",[id]);if(!r.rowCount)throw Object.assign(Error('Administrator not found'),{status:404});await audit(user,'admin.status_changed','admin',id,{},event);return json(200,{item:r.rows[0]})}
   if(data.role!==undefined){if(user.role!=='owner')throw Object.assign(Error('Only the owner can change administrator roles'),{status:403});if(!['owner','admin','support','viewer'].includes(data.role))throw Object.assign(Error('Invalid administrator role'),{status:400})}if(data.email!==undefined&&!/^\S+@\S+\.\S+$/.test(data.email))throw Object.assign(Error('Invalid email address'),{status:400});const fields=[],values=[];for(const key of ['name','email','role'])if(data[key]!==undefined){values.push(key==='email'?String(data[key]).toLowerCase():data[key]);fields.push(key+'=
   if(data.password){if(data.password.length<12)throw Object.assign(Error('Password must be at least 12 characters'),{status:400});values.push(await bcrypt.hash(data.password,12));fields.push('password_hash=$'+values.length)}
   if(!fields.length)throw Object.assign(Error('No changes supplied'),{status:400});values.push(id);
   const r=await db().query('UPDATE admins SET '+fields.join(',')+',updated_at=NOW() WHERE id=$'+values.length+' RETURNING id,name,email,role,status,last_login_at,created_at',values);
   if(!r.rowCount)throw Object.assign(Error('Administrator not found'),{status:404});await audit(user,'admin.updated','admin',id,{},event);return json(200,{item:r.rows[0]})
  }
  if(path==='users'&&method==='GET'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const r=await db().query('SELECT id,name,email,status,notes,created_at,updated_at FROM managed_users ORDER BY created_at DESC');return json(200,{items:r.rows})}
  if(path==='users'&&method==='POST'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});if(!data.name||!/^\\S+@\\S+\\.\\S+$/.test(data.email||''))throw Object.assign(Error('Valid name and email are required'),{status:400});const r=await db().query('INSERT INTO managed_users(name,email,notes) VALUES($1,lower($2),$3) RETURNING *',[data.name,data.email,data.notes||null]);await audit(user,'user.created','user',r.rows[0].id,{},event);return json(201,{item:r.rows[0]})}
  const managedUserMatch=path.match(/^users\\/([\\w-]+)$/);
  if(managedUserMatch&&method==='PATCH'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const id=managedUserMatch[1];if(data.status==='toggle'){const r=await db().query("UPDATE managed_users SET status=CASE WHEN status='active' THEN 'suspended' ELSE 'active' END,updated_at=NOW() WHERE id=$1 RETURNING id,status",[id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.status_changed','user',id,{},event);return json(200,{item:r.rows[0]})}const r=await db().query('UPDATE managed_users SET name=COALESCE($1,name),email=COALESCE(lower($2),email),notes=COALESCE($3,notes),updated_at=NOW() WHERE id=$4 RETURNING id,name,email,status,notes,created_at',[data.name||null,data.email||null,data.notes??null,id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.updated','user',id,{},event);return json(200,{item:r.rows[0]})}
  if(managedUserMatch&&method==='DELETE'){if(user.role!=='owner')throw Object.assign(Error('Only the owner can delete user records'),{status:403});const id=managedUserMatch[1],r=await db().query('DELETE FROM managed_users WHERE id=$1 RETURNING id',[id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.deleted','user',id,{},event);return json(200,{ok:true})}
  if(path==='devices'&&method==='GET'){const r=await db().query('SELECT * FROM devices ORDER BY created_at DESC');return json(200,{items:r.rows})}
  const deviceMatch=path.match(/^devices\/([\w-]+)$/);
  if(deviceMatch&&method==='PATCH'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const id=deviceMatch[1],r=await db().query("UPDATE devices SET status=CASE WHEN status='active' THEN 'revoked' ELSE 'active' END WHERE id=$1 RETURNING id,status",[id]);if(!r.rowCount)throw Object.assign(Error('Device not found'),{status:404});await audit(user,'device.access_changed','device',id,{},event);return json(200,{item:r.rows[0]})}
  if(path==='notifications'&&method==='GET'){const r=await db().query('SELECT id,title,message,audience,status,created_at FROM notifications ORDER BY created_at DESC LIMIT 100');return json(200,{items:r.rows})}
  if(path==='notifications'&&method==='POST'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});if(!data.title||!data.message)throw Object.assign(Error('Title and message are required'),{status:400});const r=await db().query('INSERT INTO notifications(title,message,audience,created_by) VALUES($1,$2,$3,$4) RETURNING *',[data.title,data.message,['all','admins'].includes(data.audience)?data.audience:'all',user.id]);await audit(user,'notification.created','notification',r.rows[0].id,{},event);return json(201,{item:r.rows[0]})}
  if(path==='activity'&&method==='GET'){const r=await db().query('SELECT id,actor_email,action,target_type,target_id,ip_address,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 150');return json(200,{items:r.rows})}
  if(path==='settings'&&method==='GET'){const r=await db().query("SELECT value FROM system_settings WHERE key='maintenance'");return json(200,{maintenance:r.rows[0]?.value?.enabled===true})}
  if(path==='settings'&&method==='PUT'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});await db().query("INSERT INTO system_settings(key,value,updated_by) VALUES('maintenance',$1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_by=EXCLUDED.updated_by,updated_at=NOW()",[JSON.stringify({enabled:!!data.maintenance}),user.id]);await audit(user,'settings.maintenance_changed','system',null,{enabled:!!data.maintenance},event);return json(200,{ok:true})}
  return json(404,{error:'Route not found'});
 }catch(error){console.error('ControlView API:',error.message);return json(error.status||500,{error:error.status?error.message:'Server error. Check Netlify function logs and environment variables.'})}
}+values.length)}
   if(data.password){if(data.password.length<12)throw Object.assign(Error('Password must be at least 12 characters'),{status:400});values.push(await bcrypt.hash(data.password,12));fields.push('password_hash=$'+values.length)}
   if(!fields.length)throw Object.assign(Error('No changes supplied'),{status:400});values.push(id);
   const r=await db().query('UPDATE admins SET '+fields.join(',')+',updated_at=NOW() WHERE id=$'+values.length+' RETURNING id,name,email,role,status,last_login_at,created_at',values);
   if(!r.rowCount)throw Object.assign(Error('Administrator not found'),{status:404});await audit(user,'admin.updated','admin',id,{},event);return json(200,{item:r.rows[0]})
  }
  if(path==='users'&&method==='GET'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const r=await db().query('SELECT id,name,email,status,notes,created_at,updated_at FROM managed_users ORDER BY created_at DESC');return json(200,{items:r.rows})}
  if(path==='users'&&method==='POST'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});if(!data.name||!/^\\S+@\\S+\\.\\S+$/.test(data.email||''))throw Object.assign(Error('Valid name and email are required'),{status:400});const r=await db().query('INSERT INTO managed_users(name,email,notes) VALUES($1,lower($2),$3) RETURNING *',[data.name,data.email,data.notes||null]);await audit(user,'user.created','user',r.rows[0].id,{},event);return json(201,{item:r.rows[0]})}
  const managedUserMatch=path.match(/^users\\/([\\w-]+)$/);
  if(managedUserMatch&&method==='PATCH'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const id=managedUserMatch[1];if(data.status==='toggle'){const r=await db().query("UPDATE managed_users SET status=CASE WHEN status='active' THEN 'suspended' ELSE 'active' END,updated_at=NOW() WHERE id=$1 RETURNING id,status",[id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.status_changed','user',id,{},event);return json(200,{item:r.rows[0]})}const r=await db().query('UPDATE managed_users SET name=COALESCE($1,name),email=COALESCE(lower($2),email),notes=COALESCE($3,notes),updated_at=NOW() WHERE id=$4 RETURNING id,name,email,status,notes,created_at',[data.name||null,data.email||null,data.notes??null,id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.updated','user',id,{},event);return json(200,{item:r.rows[0]})}
  if(managedUserMatch&&method==='DELETE'){if(user.role!=='owner')throw Object.assign(Error('Only the owner can delete user records'),{status:403});const id=managedUserMatch[1],r=await db().query('DELETE FROM managed_users WHERE id=$1 RETURNING id',[id]);if(!r.rowCount)throw Object.assign(Error('User not found'),{status:404});await audit(user,'user.deleted','user',id,{},event);return json(200,{ok:true})}
  if(path==='devices'&&method==='GET'){const r=await db().query('SELECT * FROM devices ORDER BY created_at DESC');return json(200,{items:r.rows})}
  const deviceMatch=path.match(/^devices\/([\w-]+)$/);
  if(deviceMatch&&method==='PATCH'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});const id=deviceMatch[1],r=await db().query("UPDATE devices SET status=CASE WHEN status='active' THEN 'revoked' ELSE 'active' END WHERE id=$1 RETURNING id,status",[id]);if(!r.rowCount)throw Object.assign(Error('Device not found'),{status:404});await audit(user,'device.access_changed','device',id,{},event);return json(200,{item:r.rows[0]})}
  if(path==='notifications'&&method==='GET'){const r=await db().query('SELECT id,title,message,audience,status,created_at FROM notifications ORDER BY created_at DESC LIMIT 100');return json(200,{items:r.rows})}
  if(path==='notifications'&&method==='POST'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});if(!data.title||!data.message)throw Object.assign(Error('Title and message are required'),{status:400});const r=await db().query('INSERT INTO notifications(title,message,audience,created_by) VALUES($1,$2,$3,$4) RETURNING *',[data.title,data.message,['all','admins'].includes(data.audience)?data.audience:'all',user.id]);await audit(user,'notification.created','notification',r.rows[0].id,{},event);return json(201,{item:r.rows[0]})}
  if(path==='activity'&&method==='GET'){const r=await db().query('SELECT id,actor_email,action,target_type,target_id,ip_address,created_at FROM activity_logs ORDER BY created_at DESC LIMIT 150');return json(200,{items:r.rows})}
  if(path==='settings'&&method==='GET'){const r=await db().query("SELECT value FROM system_settings WHERE key='maintenance'");return json(200,{maintenance:r.rows[0]?.value?.enabled===true})}
  if(path==='settings'&&method==='PUT'){if(!elevated.includes(user.role))throw Object.assign(Error('Insufficient permissions'),{status:403});await db().query("INSERT INTO system_settings(key,value,updated_by) VALUES('maintenance',$1,$2) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value,updated_by=EXCLUDED.updated_by,updated_at=NOW()",[JSON.stringify({enabled:!!data.maintenance}),user.id]);await audit(user,'settings.maintenance_changed','system',null,{enabled:!!data.maintenance},event);return json(200,{ok:true})}
  return json(404,{error:'Route not found'});
 }catch(error){console.error('ControlView API:',error.message);return json(error.status||500,{error:error.status?error.message:'Server error. Check Netlify function logs and environment variables.'})}
}