// server.js
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const path = require('path');
const fs = require('fs');
const { nanoid } = require('nanoid');
const low = require('lowdb');
const FileSync = require('lowdb/adapters/FileSync');

const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev_secret_change_me';
const UPLOAD_DIR = path.join(__dirname, 'uploads');
if (!fs.existsSync(UPLOAD_DIR)) fs.mkdirSync(UPLOAD_DIR);

// lowdb setup
const adapter = new FileSync('db.json');
const db = low(adapter);

// initialize defaults
db.defaults({ users: [], runs: [] }).write();

// multer setup (store in uploads/)
const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, UPLOAD_DIR),
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, Date.now() + '_' + nanoid(8) + ext);
  }
});
const upload = multer({ storage });

// express app
const app = express();
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(UPLOAD_DIR)); // serve uploaded files

// Serve frontend files (index.html placed in project root)
app.use(express.static(path.join(__dirname, 'public')));

// Utility
function signToken(user) {
  return jwt.sign({ uid: user.id, email: user.email }, JWT_SECRET, { expiresIn: '7d' });
}
function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'Missing auth' });
  const token = auth.split(' ')[1];
  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.user = db.get('users').find({ id: decoded.uid }).value();
    if (!req.user) return res.status(401).json({ error: 'User not found' });
    next();
  } catch (e) {
    return res.status(401).json({ error: 'Invalid token' });
  }
}

/* ---------- Auth endpoints ---------- */

// Sign up
app.post('/api/signup', async (req, res) => {
  try {
    const { name, email, password, avatarUrl } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const existing = db.get('users').find({ email }).value();
    if (existing) return res.status(400).json({ error: 'Email already in use' });
    const hash = await bcrypt.hash(password, 10);
    const newUser = {
      id: nanoid(10),
      name: name || email.split('@')[0],
      email,
      passwordHash: hash,
      avatarUrl: avatarUrl || null,
      createdAt: Date.now()
    };
    db.get('users').push(newUser).write();
    const token = signToken(newUser);
    res.json({ token, user: { id: newUser.id, name: newUser.name, email: newUser.email, avatarUrl: newUser.avatarUrl } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Login
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    const user = db.get('users').find({ email }).value();
    if (!user) return res.status(400).json({ error: 'Invalid credentials' });
    const ok = await bcrypt.compare(password, user.passwordHash);
    if (!ok) return res.status(400).json({ error: 'Invalid credentials' });
    const token = signToken(user);
    res.json({ token, user: { id: user.id, name: user.name, email: user.email, avatarUrl: user.avatarUrl } });
  } catch (e) {
    res.status(500).json({ error: e.message });
  }
});

// Upload avatar or run photo
app.post('/api/upload', upload.single('file'), (req, res) => {
  if (!req.file) return res.status(400).json({ error: 'No file' });
  const url = `${req.protocol}://${req.get('host')}/uploads/${req.file.filename}`;
  res.json({ url });
});

/* ---------- User endpoints ---------- */

// Get current user (requires auth)
app.get('/api/me', authMiddleware, (req, res) => {
  const { id, name, email, avatarUrl, createdAt } = req.user;
  res.json({ id, name, email, avatarUrl, createdAt });
});

// Update profile (name / avatar)
app.put('/api/me', authMiddleware, (req, res) => {
  const { name, avatarUrl } = req.body;
  db.get('users').find({ id: req.user.id }).assign({ name: name || req.user.name, avatarUrl: avatarUrl || req.user.avatarUrl }).write();
  const u = db.get('users').find({ id: req.user.id }).value();
  res.json({ id: u.id, name: u.name, email: u.email, avatarUrl: u.avatarUrl });
});

/* ---------- Runs endpoints ---------- */

// Create a run (authenticated)
app.post('/api/runs', authMiddleware, (req, res) => {
  const { title, distance, duration, notes, photoUrl } = req.body;
  if (distance == null || duration == null) return res.status(400).json({ error: 'distance and duration required' });
  const run = {
    id: nanoid(12),
    ownerId: req.user.id,
    ownerName: req.user.name,
    title: title || 'Run',
    distance: Number(distance),
    duration: Number(duration),
    notes: notes || '',
    photoUrl: photoUrl || null,
    createdAt: Date.now()
  };
  db.get('runs').push(run).write();
  res.json({ run });
});

// Get recent runs (public)
app.get('/api/runs', (req, res) => {
  const runs = db.get('runs').sortBy('createdAt').reverse().take(100).value();
  res.json({ runs });
});

// Get a single run
app.get('/api/runs/:id', (req, res) => {
  const run = db.get('runs').find({ id: req.params.id }).value();
  if (!run) return res.status(404).json({ error: 'Not found' });
  res.json({ run });
});

// Delete a run (owner only)
app.delete('/api/runs/:id', authMiddleware, (req, res) => {
  const run = db.get('runs').find({ id: req.params.id }).value();
  if (!run) return res.status(404).json({ error: 'Not found' });
  if (run.ownerId !== req.user.id) return res.status(403).json({ error: 'Not allowed' });
  db.get('runs').remove({ id: req.params.id }).write();
  res.json({ ok: true });
});

/* ---------- Leaderboard (simple client-side aggregate endpoint) ---------- */
app.get('/api/leaderboard', (req, res) => {
  // aggregate total distance per user
  const runs = db.get('runs').value();
  const users = db.get('users').value();
  const totals = {};
  runs.forEach(r => {
    totals[r.ownerId] = totals[r.ownerId] || { ownerName: r.ownerName, total: 0 };
    totals[r.ownerId].total += Number(r.distance || 0);
  });
  const arr = Object.keys(totals).map(uid => ({ uid, name: totals[uid].ownerName, total: totals[uid].total }));
  arr.sort((a,b) => b.total - a.total);
  res.json({ leaderboard: arr });
});

/* ---------- Simple health ---------- */
app.get('/api/ping', (req, res) => res.json({ pong: true }));

// fallback: serve index.html for SPA (if you put frontend in /public)
app.get('*', (req, res) => {
  const p = path.join(__dirname, 'public', 'index.html');
  if (fs.existsSync(p)) return res.sendFile(p);
  res.status(404).send('Not found');
});

app.listen(PORT, () => console.log('Server running on http://localhost:' + PORT));
