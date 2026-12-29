require('dotenv').config();
const express=require('express'),mongoose=require('mongoose'),helmet=require('helmet'),rateLimit=require('express-rate-limit'),cookies=require('cookie-parser'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),crypto=require('crypto');
const {MONGO_URI,JWT_SECRET,ENC_KEY}=process.env;
if(!JWT_SECRET||!/^[0-9a-f]{64}$/i.test(ENC_KEY||''))throw Error('Set JWT_SECRET and a 64-hex ENC_KEY in .env');
const model=(n,s)=>mongoose.model(n,new mongoose.Schema(s,{timestamps:true}));
const User=model('User',{email:{type:String,unique:true},password:String,balance:{type:Number,default:10000},otp:Object});
const Tx=model('Tx',{from:String,to:String,amount:Number,note:String});
const Audit=model('Audit',{email:String,action:String,ip:String});
const key=Buffer.from(ENC_KEY,'hex');
const enc=t=>{const iv=crypto.randomBytes(12),c=crypto.createCipheriv('aes-256-gcm',key,iv),d=Buffer.concat([c.update(t,'utf8'),c.final()]);return [iv,c.getAuthTag(),d].map(b=>b.toString('hex')).join(':')};
const dec=s=>{const [iv,tag,d]=s.split(':').map(x=>Buffer.from(x,'hex')),c=crypto.createDecipheriv('aes-256-gcm',key,iv);c.setAuthTag(tag);return c.update(d,undefined,'utf8')+c.final('utf8')};
const hash=s=>crypto.createHash('sha256').update(s).digest('hex');
const log=(req,email,action)=>Audit.create({email,action,ip:req.ip});
async function sendOtp(user,data){const code=String(crypto.randomInt(100000,1000000));
  await User.updateOne({_id:user._id},{otp:{hash:hash(code),exp:Date.now()+300000,tries:0,data}});
  console.log(`[SIMULATED SMS] OTP for ${user.email}: ${code}`);}
async function useOtp(email,code,type){
  const u=await User.findOneAndUpdate({email,'otp.data.type':type,'otp.tries':{$lt:3},'otp.exp':{$gt:Date.now()}},{$inc:{'otp.tries':1}},{new:true});
  if(!u||u.otp.hash!==hash(String(code)))return null;
  const used=await User.updateOne({_id:u._id,'otp.hash':u.otp.hash},{$unset:{otp:1}});
  return used.modifiedCount?u:null;}
const app=express();
app.use(helmet(),express.json({limit:'10kb'}),cookies(),express.static('public'));
app.use('/api',rateLimit({windowMs:900000,limit:100}));
// CSRF: reject cross-origin writes (plus SameSite cookie)
app.use((req,res,next)=>req.method==='POST'&&req.get('origin')!==`${req.protocol}://${req.get('host')}`?res.status(403).json({error:'Bad origin'}):next());
const wrap=f=>(q,r)=>f(q,r).catch(e=>{console.error(e);r.status(500).json({error:'Server error'})});
const strict=rateLimit({windowMs:900000,limit:60});
const str=v=>typeof v==='string'?v.trim():''; // blocks NoSQL operator injection
const creds=b=>({email:str(b.email).toLowerCase(),password:str(b.password)});
const auth=(req,res,next)=>{try{req.email=jwt.verify(req.cookies.token,JWT_SECRET).email;next()}catch{res.status(401).json({error:'Please log in'})}};
app.post('/api/register',strict,wrap(async(req,res)=>{const {email,password}=creds(req.body);
  if(!/^\S+@\S+\.\S+$/.test(email)||password.length<8)return res.status(400).json({error:'Valid email and 8+ character password needed'});
  if(await User.exists({email}))return res.status(400).json({error:'Cannot register this email'});
  await User.create({email,password:await bcrypt.hash(password,12)});await log(req,email,'register');res.json({message:'Registered. Now log in'})}));
app.post('/api/login',strict,wrap(async(req,res)=>{const {email,password}=creds(req.body),u=await User.findOne({email});
  if(!u||!await bcrypt.compare(password,u.password)){await log(req,email,'login failed');return res.status(401).json({error:'Invalid credentials'})}
  await sendOtp(u,{type:'login'});res.json({message:'OTP sent (see server terminal)'})}));
app.post('/api/verify',strict,wrap(async(req,res)=>{const email=creds(req.body).email;
  if(!await useOtp(email,str(req.body.otp),'login'))return res.status(401).json({error:'Wrong or expired OTP'});
  res.cookie('token',jwt.sign({email},JWT_SECRET,{expiresIn:'15m'}),{httpOnly:true,sameSite:'strict',secure:process.env.NODE_ENV==='production',maxAge:900000});
  await log(req,email,'login');res.json({message:'Logged in'})}));
app.get('/api/me',auth,wrap(async(req,res)=>{const u=await User.findOne({email:req.email}),tx=await Tx.find({$or:[{from:req.email},{to:req.email}]}).sort('-createdAt').limit(20);
  res.json({email:u.email,balance:u.balance,history:tx.map(t=>({from:t.from,to:t.to,amount:t.amount,note:dec(t.note)}))})}));
app.post('/api/transfer',strict,auth,wrap(async(req,res)=>{const to=str(req.body.to).toLowerCase(),amount=Number(req.body.amount),note=str(req.body.note).slice(0,100);
  if(!Number.isInteger(amount)||amount<1||amount>50000||to===req.email||!await User.exists({email:to}))return res.status(400).json({error:'Check receiver and amount (1 to 50000)'});
  await sendOtp(await User.findOne({email:req.email}),{type:'transfer',to,amount,note});res.json({message:'OTP sent (see server terminal)'})}));
app.post('/api/confirm',strict,auth,wrap(async(req,res)=>{const u=await useOtp(req.email,str(req.body.otp),'transfer');
  if(!u)return res.status(401).json({error:'Wrong or expired OTP'});
  const {to,amount,note}=u.otp.data;
  await (async session=>{
    const d=await User.updateOne({email:u.email,balance:{$gte:amount}},{$inc:{balance:-amount}},{session});
    if(!d.modifiedCount)throw Error('Insufficient balance');
    await User.updateOne({email:to},{$inc:{balance:amount}},{session});
    await Tx.create([{from:u.email,to,amount,note:enc(note)}],{session});})(null);
  await log(req,u.email,`transfer ${amount} to ${to}`);res.json({message:'Transfer successful'})}));
app.post('/api/logout',(q,r)=>r.clearCookie('token').json({message:'Logged out'}));
mongoose.connect(MONGO_URI).then(()=>app.listen(4000,()=>console.log('http://localhost:4000'))).catch(e=>{console.error(e.message);process.exit(1)});
