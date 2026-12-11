require('dotenv').config();
const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const fs = require('fs');
const path = require('path');

const app = express();
app.use(express.json());
app.use(express.static('public'));

// ================= 資料庫設定 (JSON 檔案) =================
const DB_USERS = path.join(__dirname, 'users.json');
const DB_ASSESSMENTS = path.join(__dirname, 'assessments.json');

// 讀寫使用者
function getUsers() {
  if (!fs.existsSync(DB_USERS)) return [];
  return JSON.parse(fs.readFileSync(DB_USERS, 'utf8') || '[]');
}
function saveUsers(users) {
  fs.writeFileSync(DB_USERS, JSON.stringify(users, null, 2));
}

// 讀寫評估日曆
function getAssessments() {
  if (!fs.existsSync(DB_ASSESSMENTS)) return [];
  return JSON.parse(fs.readFileSync(DB_ASSESSMENTS, 'utf8') || '[]');
}
function saveAssessments(assessments) {
  fs.writeFileSync(DB_ASSESSMENTS, JSON.stringify(assessments, null, 2));
}

// ================= 基礎 API =================

// 註冊
app.post('/api/register', async (req, res) => {
  try {
    const { name, email, password, isHsu, programme, yearOfEntrance, studentId } = req.body;
    const users = getUsers();

    if (!name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
    if (users.find(u => u.email === email)) return res.status(409).json({ error: 'Email exists' });

    if (isHsu) {
      if (!programme || !yearOfEntrance || !studentId) return res.status(400).json({ error: 'HSU fields missing' });
      if (!/^s\d{6}$/.test(studentId)) return res.status(400).json({ error: 'Student ID format must be s123456' });
    }

    const passwordHash = await bcrypt.hash(password, 10);
    const newUser = {
      id: Date.now().toString(), // 改用字串確保唯一
      name, email, passwordHash,
      isHsu: !!isHsu,
      programme: isHsu ? programme : null,
      yearOfEntrance: isHsu ? yearOfEntrance : null,
      studentId: isHsu ? studentId : null,
      loginCount: 0,
      lastLoginAt: null
    };

    users.push(newUser);
    saveUsers(users);
    res.status(201).json({ message: 'Registered successfully' });
  } catch (err) {
    res.status(500).json({ error: 'Server error' });
  }
});

// 登入
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const users = getUsers();
  const user = users.find(u => u.email === email);
  
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, user.passwordHash);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });

  user.lastLoginAt = new Date().toISOString();
  user.loginCount = (user.loginCount || 0) + 1;
  saveUsers(users);

  const token = jwt.sign({ userId: user.id }, process.env.JWT_SECRET, { expiresIn: '1d' });
  res.json({ token, name: user.name, programme: user.programme, isHsu: user.isHsu });
});

// 受保護的 API (僅限管理員 Token)
function requireApiToken(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  if (token !== process.env.API_TOKEN) return res.status(401).json({ error: 'Unauthorized' });
  next();
}

app.get('/api/users', requireApiToken, (req, res) => {
  const users = getUsers().map(({ passwordHash, ...rest }) => rest);
  res.json({ count: users.length, generated_at: new Date().toISOString(), users });
});

// ================= 進階功能 API (需要用戶登入 JWT) =================
function requireLogin(req, res, next) {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7) : '';
  try {
    const payload = jwt.verify(token, process.env.JWT_SECRET);
    req.userId = payload.userId;
    next();
  } catch {
    res.status(401).json({ error: 'Please login' });
  }
}

// 新增評估/死線
app.post('/api/assessments', requireLogin, (req, res) => {
  const { moduleCode, title, dueDate } = req.body;
  if (!moduleCode || !title || !dueDate) return res.status(400).json({ error: 'Missing fields' });

  const assessments = getAssessments();
  const newItem = {
    id: Date.now().toString(),
    moduleCode,
    title,
    dueDate,
    createdBy: req.userId,
    createdAt: new Date().toISOString()
  };
  assessments.push(newItem);
  saveAssessments(assessments);
  res.status(201).json(newItem);
});

// 取得所有評估
app.get('/api/assessments', requireLogin, (req, res) => {
  const assessments = getAssessments();
  // 依照截止日期排序
  assessments.sort((a, b) => new Date(a.dueDate) - new Date(b.dueDate));
  res.json(assessments);
});

// 推薦同系好友
app.get('/api/recommendations', requireLogin, (req, res) => {
  const users = getUsers();
  const me = users.find(u => u.id === req.userId);
  
  if (!me || !me.programme) return res.json({ users: [] });

  const recommended = users.filter(u => u.programme === me.programme && u.id !== req.userId)
    .map(u => ({ name: u.name, programme: u.programme, year: u.yearOfEntrance }));
    
  res.json({ users: recommended });
});

// ================= 啟動 =================
const PORT = 3000;
app.listen(PORT, () => {
  console.log(`\n✅ Server running at http://localhost:${PORT}`);
  console.log(`🔑 API Token: ${process.env.API_TOKEN}`);
});