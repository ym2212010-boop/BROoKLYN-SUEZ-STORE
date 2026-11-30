const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const Database = require('better-sqlite3');
const multer = require('multer');
const path = require('path');
const fs = require('fs');

const app = express();
const PORT = process.env.PORT || 3000;
const DB_FILE = path.join(__dirname, 'brooklyn.db');
const db = new Database(DB_FILE);
db.pragma('journal_mode = WAL');

db.exec(`
CREATE TABLE IF NOT EXISTS admins (id INTEGER PRIMARY KEY, username TEXT UNIQUE, password_hash TEXT);
CREATE TABLE IF NOT EXISTS products (
 id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, category TEXT NOT NULL,
 description TEXT DEFAULT '', price REAL NOT NULL, sizes TEXT DEFAULT 'S,M,L,XL',
 colors TEXT DEFAULT '', stock INTEGER DEFAULT 0, image TEXT DEFAULT '', active INTEGER DEFAULT 1,
 created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS orders (
 id INTEGER PRIMARY KEY AUTOINCREMENT, customer TEXT NOT NULL, phone TEXT NOT NULL,
 address TEXT NOT NULL, items TEXT NOT NULL, total REAL NOT NULL,
 status TEXT DEFAULT 'جديد', created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);
const adminCount = db.prepare('SELECT COUNT(*) n FROM admins').get().n;
if (!adminCount) {
  const username = process.env.ADMIN_USER || 'admin';
  const password = process.env.ADMIN_PASSWORD || 'Brooklyn@2026';
  db.prepare('INSERT INTO admins(username,password_hash) VALUES(?,?)').run(username, bcrypt.hashSync(password, 10));
  console.log(`Initial admin created: ${username}. Change the password after first login.`);
}

const uploadDir = path.join(__dirname, 'public', 'uploads');
fs.mkdirSync(uploadDir, { recursive: true });
const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, uploadDir),
  filename: (_, file, cb) => cb(null, Date.now() + '-' + Math.round(Math.random()*1e9) + path.extname(file.originalname).toLowerCase())
});
const upload = multer({ storage, limits: { fileSize: 5 * 1024 * 1024 }, fileFilter: (_, file, cb) => {
  cb(null, /^image\/(jpeg|png|webp|gif)$/.test(file.mimetype));
}});

app.use(express.urlencoded({ extended: true }));
app.use(express.json());
app.use(session({
  secret: process.env.SESSION_SECRET || 'replace-this-secret-before-deployment',
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: process.env.NODE_ENV === 'production', maxAge: 8*60*60*1000 }
}));
app.use(express.static(path.join(__dirname, 'public')));

function adminOnly(req,res,next){ if(req.session.admin) return next(); return res.redirect('/admin/login'); }
function money(n){ return Number(n).toLocaleString('en-EG',{maximumFractionDigits:2}) + ' ج.م'; }
app.locals.money = money;

app.get('/', (req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.get('/api/products', (req,res)=>{
  const rows = db.prepare('SELECT id,name,category,description,price,sizes,colors,stock,image FROM products WHERE active=1 ORDER BY id DESC').all();
  res.json(rows);
});
app.post('/api/orders', (req,res)=>{
  const {customer,phone,address,items} = req.body;
  if(!customer || !phone || !address || !Array.isArray(items) || !items.length) return res.status(400).json({error:'من فضلك أكمل بيانات الطلب.'});
  let total = 0, clean = [];
  for(const item of items){
    const p = db.prepare('SELECT id,name,price,stock FROM products WHERE id=? AND active=1').get(Number(item.id));
    const qty = Math.max(1, Math.min(20, Number(item.qty)||1));
    if(!p || p.stock < qty) return res.status(400).json({error:`الكمية غير متاحة للمنتج ${p ? p.name : ''}`});
    total += p.price * qty;
    clean.push({id:p.id,name:p.name,price:p.price,qty,size:String(item.size||''),color:String(item.color||'')});
  }
  const result = db.prepare('INSERT INTO orders(customer,phone,address,items,total) VALUES(?,?,?,?,?)')
    .run(customer,phone,address,JSON.stringify(clean),total);
  for(const item of clean) db.prepare('UPDATE products SET stock=stock-? WHERE id=?').run(item.qty,item.id);
  res.json({ok:true,orderId:result.lastInsertRowid,total});
});

app.get('/admin/login',(req,res)=>res.sendFile(path.join(__dirname,'public','login.html')));
app.post('/admin/login',(req,res)=>{
  const user = db.prepare('SELECT * FROM admins WHERE username=?').get(req.body.username);
  if(!user || !bcrypt.compareSync(req.body.password||'',user.password_hash)) return res.redirect('/admin/login?error=1');
  req.session.admin = user.username; res.redirect('/admin');
});
app.post('/admin/logout',(req,res)=>req.session.destroy(()=>res.redirect('/')));
app.get('/admin',(req,res)=>{ if(!req.session.admin) return res.redirect('/admin/login'); res.sendFile(path.join(__dirname,'public','admin.html')); });
app.get('/api/admin/products',adminOnly,(req,res)=>res.json(db.prepare('SELECT * FROM products ORDER BY id DESC').all()));
app.post('/api/admin/products',adminOnly,upload.single('image'),(req,res)=>{
  const {name,category,description,price,sizes,colors,stock} = req.body;
  if(!name || !category || !Number.isFinite(Number(price))) return res.status(400).json({error:'راجع اسم المنتج والقسم والسعر.'});
  const image = req.file ? '/uploads/'+req.file.filename : '';
  const result = db.prepare('INSERT INTO products(name,category,description,price,sizes,colors,stock,image) VALUES(?,?,?,?,?,?,?,?)')
    .run(name,category,description||'',Number(price),sizes||'S,M,L,XL',colors||'',Math.max(0,Number(stock)||0),image);
  res.json({ok:true,id:result.lastInsertRowid});
});
app.put('/api/admin/products/:id',adminOnly,upload.single('image'),(req,res)=>{
  const p = db.prepare('SELECT * FROM products WHERE id=?').get(req.params.id);
  if(!p) return res.status(404).json({error:'المنتج غير موجود.'});
  const b=req.body;
  db.prepare('UPDATE products SET name=?,category=?,description=?,price=?,sizes=?,colors=?,stock=?,image=?,active=? WHERE id=?')
    .run(b.name||p.name,b.category||p.category,b.description??p.description,Number(b.price??p.price),b.sizes??p.sizes,b.colors??p.colors,
      Math.max(0,Number(b.stock??p.stock)||0),req.file?'/uploads/'+req.file.filename:p.image,Number(b.active??p.active),p.id);
  res.json({ok:true});
});
app.delete('/api/admin/products/:id',adminOnly,(req,res)=>{
  db.prepare('DELETE FROM products WHERE id=?').run(req.params.id); res.json({ok:true});
});
app.get('/api/admin/orders',adminOnly,(req,res)=>res.json(db.prepare('SELECT * FROM orders ORDER BY id DESC').all()));
app.put('/api/admin/orders/:id',adminOnly,(req,res)=>{
  const allowed=['جديد','قيد التجهيز','تم الشحن','مكتمل','ملغي'];
  if(!allowed.includes(req.body.status)) return res.status(400).json({error:'حالة غير صحيحة'});
  db.prepare('UPDATE orders SET status=? WHERE id=?').run(req.body.status,req.params.id); res.json({ok:true});
});
app.post('/admin/change-password',adminOnly,(req,res)=>{
  const {oldPassword,newPassword}=req.body;
  const user=db.prepare('SELECT * FROM admins WHERE username=?').get(req.session.admin);
  if(!bcrypt.compareSync(oldPassword||'',user.password_hash) || !newPassword || newPassword.length<10) return res.status(400).send('كلمة المرور الحالية غير صحيحة أو الجديدة أقل من 10 أحرف.');
  db.prepare('UPDATE admins SET password_hash=? WHERE id=?').run(bcrypt.hashSync(newPassword,10),user.id);
  res.send('تم تغيير كلمة المرور. <a href="/admin">العودة للوحة التحكم</a>');
});
app.listen(PORT,()=>console.log(`BROoKLYN running at http://localhost:${PORT}`));
