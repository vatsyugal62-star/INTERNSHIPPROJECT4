/**
 * Blog Platform with Comments — SINGLE FILE full-stack application
 * -------------------------------------------------------------
 * Backend:  Node.js + Express + SQLite (file-based, auto-created)
 * Frontend: Embedded HTML + CSS + JavaScript (served from the same file)
 * Auth:     Session-based, passwords hashed with bcryptjs
 *
 * Run:  node server.js
 * Open: http://localhost:3000
 * -------------------------------------------------------------
 */

const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const sqlite3 = require('sqlite3').verbose();
const path = require('path');

const app = express();
const PORT = process.env.PORT || 3000;

/* ============================================================
   DATABASE SETUP (SQLite — creates blog.db automatically)
   ============================================================ */
const db = new sqlite3.Database(path.join(__dirname, 'blog.db'));

db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS posts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    title TEXT NOT NULL,
    content TEXT NOT NULL,
    author_id INTEGER NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (author_id) REFERENCES users(id)
  )`);

  db.run(`CREATE TABLE IF NOT EXISTS comments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id INTEGER NOT NULL,
    author_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (post_id) REFERENCES posts(id) ON DELETE CASCADE,
    FOREIGN KEY (author_id) REFERENCES users(id)
  )`);
});

/* ============================================================
   MIDDLEWARE
   ============================================================ */
app.use(express.json());
app.use(session({
  secret: 'blog-platform-secret-key-change-in-production',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 1000 * 60 * 60 * 24 } // 24 hours
}));

function requireAuth(req, res, next) {
  if (!req.session.userId) {
    return res.status(401).json({ error: 'You must be logged in.' });
  }
  next();
}

/* ============================================================
   AUTH API
   ============================================================ */
app.post('/api/register', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password || username.trim().length < 3 || password.length < 4) {
    return res.status(400).json({ error: 'Username (3+ chars) and password (4+ chars) are required.' });
  }
  const hash = bcrypt.hashSync(password, 10);
  db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username.trim(), hash], function (err) {
    if (err) {
      if (err.message.includes('UNIQUE')) {
        return res.status(409).json({ error: 'Username already taken.' });
      }
      return res.status(500).json({ error: 'Server error during registration.' });
    }
    req.session.userId = this.lastID;
    req.session.username = username.trim();
    res.json({ id: this.lastID, username: username.trim() });
  });
});

app.post('/api/login', (req, res) => {
  const { username, password } = req.body;
  db.get('SELECT * FROM users WHERE username = ?', [username], (err, user) => {
    if (err) return res.status(500).json({ error: 'Server error.' });
    if (!user || !bcrypt.compareSync(password || '', user.password)) {
      return res.status(401).json({ error: 'Invalid username or password.' });
    }
    req.session.userId = user.id;
    req.session.username = user.username;
    res.json({ id: user.id, username: user.username });
  });
});

app.post('/api/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/me', (req, res) => {
  if (!req.session.userId) return res.json({ user: null });
  res.json({ user: { id: req.session.userId, username: req.session.username } });
});

/* ============================================================
   POSTS API (CRUD)
   ============================================================ */
app.get('/api/posts', (req, res) => {
  const sql = `SELECT posts.*, users.username AS author,
               (SELECT COUNT(*) FROM comments WHERE comments.post_id = posts.id) AS comment_count
               FROM posts JOIN users ON posts.author_id = users.id
               ORDER BY posts.created_at DESC`;
  db.all(sql, [], (err, rows) => {
    if (err) return res.status(500).json({ error: 'Failed to fetch posts.' });
    res.json(rows);
  });
});

app.get('/api/posts/:id', (req, res) => {
  const sql = `SELECT posts.*, users.username AS author
               FROM posts JOIN users ON posts.author_id = users.id
               WHERE posts.id = ?`;
  db.get(sql, [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found.' });
    const commentSql = `SELECT comments.*, users.username AS author
                         FROM comments JOIN users ON comments.author_id = users.id
                         WHERE comments.post_id = ? ORDER BY comments.created_at ASC`;
    db.all(commentSql, [req.params.id], (err2, comments) => {
      if (err2) return res.status(500).json({ error: 'Failed to fetch comments.' });
      res.json({ ...post, comments });
    });
  });
});

app.post('/api/posts', requireAuth, (req, res) => {
  const { title, content } = req.body;
  if (!title || !title.trim() || !content || !content.trim()) {
    return res.status(400).json({ error: 'Title and content are required.' });
  }
  db.run('INSERT INTO posts (title, content, author_id) VALUES (?, ?, ?)',
    [title.trim(), content.trim(), req.session.userId],
    function (err) {
      if (err) return res.status(500).json({ error: 'Failed to create post.' });
      res.json({ id: this.lastID });
    });
});

app.put('/api/posts/:id', requireAuth, (req, res) => {
  const { title, content } = req.body;
  db.get('SELECT * FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found.' });
    if (post.author_id !== req.session.userId) {
      return res.status(403).json({ error: 'You can only edit your own posts.' });
    }
    db.run('UPDATE posts SET title = ?, content = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?',
      [title.trim(), content.trim(), req.params.id],
      (err2) => {
        if (err2) return res.status(500).json({ error: 'Failed to update post.' });
        res.json({ ok: true });
      });
  });
});

app.delete('/api/posts/:id', requireAuth, (req, res) => {
  db.get('SELECT * FROM posts WHERE id = ?', [req.params.id], (err, post) => {
    if (err || !post) return res.status(404).json({ error: 'Post not found.' });
    if (post.author_id !== req.session.userId) {
      return res.status(403).json({ error: 'You can only delete your own posts.' });
    }
    db.run('DELETE FROM comments WHERE post_id = ?', [req.params.id], () => {
      db.run('DELETE FROM posts WHERE id = ?', [req.params.id], (err2) => {
        if (err2) return res.status(500).json({ error: 'Failed to delete post.' });
        res.json({ ok: true });
      });
    });
  });
});

/* ============================================================
   COMMENTS API
   ============================================================ */
app.post('/api/posts/:id/comments', requireAuth, (req, res) => {
  const { content } = req.body;
  if (!content || !content.trim()) {
    return res.status(400).json({ error: 'Comment cannot be empty.' });
  }
  db.run('INSERT INTO comments (post_id, author_id, content) VALUES (?, ?, ?)',
    [req.params.id, req.session.userId, content.trim()],
    function (err) {
      if (err) return res.status(500).json({ error: 'Failed to add comment.' });
      res.json({ id: this.lastID });
    });
});

app.delete('/api/comments/:id', requireAuth, (req, res) => {
  db.get('SELECT * FROM comments WHERE id = ?', [req.params.id], (err, comment) => {
    if (err || !comment) return res.status(404).json({ error: 'Comment not found.' });
    if (comment.author_id !== req.session.userId) {
      return res.status(403).json({ error: 'You can only delete your own comments.' });
    }
    db.run('DELETE FROM comments WHERE id = ?', [req.params.id], (err2) => {
      if (err2) return res.status(500).json({ error: 'Failed to delete comment.' });
      res.json({ ok: true });
    });
  });
});

/* ============================================================
   FRONTEND — single embedded HTML/CSS/JS page
   ============================================================ */
app.get('/', (req, res) => {
  res.send(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>BlogSpace — Blog Platform with Comments</title>
<style>
  :root {
    --primary: #4f46e5;
    --primary-dark: #4338ca;
    --danger: #dc2626;
    --bg: #f5f6fb;
    --card: #ffffff;
    --text: #1f2330;
    --muted: #6b7280;
    --border: #e5e7eb;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    background: var(--bg);
    color: var(--text);
  }
  nav {
    background: var(--card);
    border-bottom: 1px solid var(--border);
    padding: 14px 24px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    position: sticky;
    top: 0;
    z-index: 10;
  }
  nav .brand { font-weight: 700; font-size: 20px; color: var(--primary); cursor: pointer; }
  nav .nav-right { display: flex; align-items: center; gap: 10px; }
  nav .username { color: var(--muted); font-size: 14px; margin-right: 4px; }
  button {
    cursor: pointer;
    border: none;
    border-radius: 8px;
    padding: 9px 16px;
    font-size: 14px;
    font-weight: 600;
    transition: 0.15s ease;
  }
  .btn-primary { background: var(--primary); color: #fff; }
  .btn-primary:hover { background: var(--primary-dark); }
  .btn-secondary { background: #eef0fb; color: var(--primary); }
  .btn-secondary:hover { background: #e0e3fa; }
  .btn-danger { background: #fde8e8; color: var(--danger); }
  .btn-danger:hover { background: #fbd2d2; }
  .btn-ghost { background: transparent; color: var(--muted); }
  .btn-ghost:hover { background: #eee; }
  main { max-width: 760px; margin: 0 auto; padding: 28px 20px 80px; }
  .card {
    background: var(--card);
    border: 1px solid var(--border);
    border-radius: 14px;
    padding: 22px;
    margin-bottom: 18px;
  }
  h1, h2, h3 { margin-top: 0; }
  input, textarea {
    width: 100%;
    padding: 10px 12px;
    border: 1px solid var(--border);
    border-radius: 8px;
    font-size: 14px;
    font-family: inherit;
    margin-bottom: 12px;
    background: #fafafe;
  }
  textarea { resize: vertical; min-height: 90px; }
  label { font-size: 13px; font-weight: 600; color: var(--muted); display: block; margin-bottom: 4px; }
  .post-title { font-size: 19px; font-weight: 700; margin-bottom: 4px; cursor: pointer; }
  .post-title:hover { color: var(--primary); }
  .post-meta { font-size: 13px; color: var(--muted); margin-bottom: 10px; }
  .post-excerpt { color: #374151; line-height: 1.5; white-space: pre-wrap; }
  .post-actions { margin-top: 12px; display: flex; gap: 8px; }
  .auth-tabs { display: flex; gap: 8px; margin-bottom: 16px; }
  .auth-tabs button { flex: 1; background: #f0f1f7; color: var(--muted); }
  .auth-tabs button.active { background: var(--primary); color: #fff; }
  .error-msg { background: #fde8e8; color: var(--danger); padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px; }
  .success-msg { background: #e6f7ec; color: #15803d; padding: 10px 12px; border-radius: 8px; font-size: 13px; margin-bottom: 12px; }
  .empty-state { text-align: center; color: var(--muted); padding: 40px 0; }
  .comment { border-top: 1px solid var(--border); padding: 12px 0; }
  .comment-meta { font-size: 12px; color: var(--muted); display: flex; justify-content: space-between; align-items: center; }
  .comment-content { margin-top: 4px; font-size: 14px; line-height: 1.4; white-space: pre-wrap; }
  .back-link { color: var(--primary); cursor: pointer; font-size: 14px; font-weight: 600; display: inline-block; margin-bottom: 14px; }
  .hidden { display: none !important; }
  .form-row-actions { display: flex; gap: 8px; }
  .badge { background: #eef0fb; color: var(--primary); font-size: 11px; padding: 2px 8px; border-radius: 999px; font-weight: 700; }
</style>
</head>
<body>

<nav>
  <div class="brand" onclick="renderPostList()">📝 BlogSpace</div>
  <div class="nav-right" id="navRight"></div>
</nav>

<main id="app"></main>

<script>
/* ==============================================================
   Frontend application state + logic (vanilla JS, calls REST API)
   ============================================================== */
let currentUser = null;
let currentPosts = [];

async function api(path, options = {}) {
  const res = await fetch(path, {
    headers: { 'Content-Type': 'application/json' },
    credentials: 'same-origin',
    ...options
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || 'Something went wrong.');
  return data;
}

function renderNav() {
  const navRight = document.getElementById('navRight');
  if (currentUser) {
    navRight.innerHTML = \`
      <span class="username">Hi, \${escapeHtml(currentUser.username)}</span>
      <button class="btn-primary" onclick="renderCreatePost()">+ New Post</button>
      <button class="btn-ghost" onclick="logout()">Logout</button>
    \`;
  } else {
    navRight.innerHTML = \`<button class="btn-primary" onclick="renderAuth()">Login / Register</button>\`;
  }
}

function escapeHtml(str) {
  const d = document.createElement('div');
  d.innerText = str == null ? '' : str;
  return d.innerHTML;
}

function formatDate(str) {
  const d = new Date(str + 'Z');
  return d.toLocaleString(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

/* ---------------- AUTH VIEWS ---------------- */
function renderAuth(tab = 'login') {
  const app = document.getElementById('app');
  app.innerHTML = \`
    <div class="card" style="max-width:400px;margin:40px auto;">
      <div class="auth-tabs">
        <button id="tabLogin" class="\${tab === 'login' ? 'active' : ''}" onclick="renderAuth('login')">Login</button>
        <button id="tabRegister" class="\${tab === 'register' ? 'active' : ''}" onclick="renderAuth('register')">Register</button>
      </div>
      <div id="authError"></div>
      <label>Username</label>
      <input id="authUsername" placeholder="Enter username" />
      <label>Password</label>
      <input id="authPassword" type="password" placeholder="Enter password" />
      <button class="btn-primary" style="width:100%;" onclick="submitAuth('\${tab}')">
        \${tab === 'login' ? 'Login' : 'Create Account'}
      </button>
    </div>
  \`;
}

async function submitAuth(tab) {
  const username = document.getElementById('authUsername').value.trim();
  const password = document.getElementById('authPassword').value;
  const errBox = document.getElementById('authError');
  errBox.innerHTML = '';
  try {
    const endpoint = tab === 'login' ? '/api/login' : '/api/register';
    const user = await api(endpoint, { method: 'POST', body: JSON.stringify({ username, password }) });
    currentUser = user;
    renderNav();
    renderPostList();
  } catch (e) {
    errBox.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
  }
}

async function logout() {
  await api('/api/logout', { method: 'POST' });
  currentUser = null;
  renderNav();
  renderPostList();
}

/* ---------------- POST LIST VIEW ---------------- */
async function renderPostList() {
  const app = document.getElementById('app');
  app.innerHTML = '<div class="empty-state">Loading posts...</div>';
  try {
    currentPosts = await api('/api/posts');
  } catch (e) {
    app.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
    return;
  }
  if (currentPosts.length === 0) {
    app.innerHTML = \`
      <div class="card empty-state">
        <h3>No posts yet</h3>
        <p>Be the first to write something!</p>
        \${currentUser ? '<button class="btn-primary" onclick="renderCreatePost()">+ New Post</button>' : '<button class="btn-primary" onclick="renderAuth()">Login to post</button>'}
      </div>\`;
    return;
  }
  app.innerHTML = currentPosts.map(p => \`
    <div class="card">
      <div class="post-title" onclick="renderPostDetail(\${p.id})">\${escapeHtml(p.title)}</div>
      <div class="post-meta">by \${escapeHtml(p.author)} · \${formatDate(p.created_at)} · <span class="badge">\${p.comment_count} comment\${p.comment_count === 1 ? '' : 's'}</span></div>
      <div class="post-excerpt">\${escapeHtml(p.content.slice(0, 220))}\${p.content.length > 220 ? '…' : ''}</div>
      <div class="post-actions">
        <button class="btn-secondary" onclick="renderPostDetail(\${p.id})">Read & Comment</button>
      </div>
    </div>
  \`).join('');
}

/* ---------------- CREATE / EDIT POST VIEW ---------------- */
function renderCreatePost() {
  if (!currentUser) return renderAuth();
  const app = document.getElementById('app');
  app.innerHTML = \`
    <div class="back-link" onclick="renderPostList()">&larr; Back to posts</div>
    <div class="card">
      <h2>New Post</h2>
      <div id="postFormError"></div>
      <label>Title</label>
      <input id="postTitle" placeholder="Post title" />
      <label>Content</label>
      <textarea id="postContent" placeholder="Write your post..."></textarea>
      <div class="form-row-actions">
        <button class="btn-primary" onclick="submitCreatePost()">Publish</button>
        <button class="btn-ghost" onclick="renderPostList()">Cancel</button>
      </div>
    </div>
  \`;
}

async function submitCreatePost() {
  const title = document.getElementById('postTitle').value.trim();
  const content = document.getElementById('postContent').value.trim();
  const errBox = document.getElementById('postFormError');
  try {
    const result = await api('/api/posts', { method: 'POST', body: JSON.stringify({ title, content }) });
    renderPostDetail(result.id);
  } catch (e) {
    errBox.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
  }
}

function renderEditPost(post) {
  const app = document.getElementById('app');
  app.innerHTML = \`
    <div class="back-link" onclick="renderPostDetail(\${post.id})">&larr; Back to post</div>
    <div class="card">
      <h2>Edit Post</h2>
      <div id="postFormError"></div>
      <label>Title</label>
      <input id="postTitle" value="\${escapeHtml(post.title)}" />
      <label>Content</label>
      <textarea id="postContent">\${escapeHtml(post.content)}</textarea>
      <div class="form-row-actions">
        <button class="btn-primary" onclick="submitEditPost(\${post.id})">Save Changes</button>
        <button class="btn-ghost" onclick="renderPostDetail(\${post.id})">Cancel</button>
      </div>
    </div>
  \`;
}

async function submitEditPost(id) {
  const title = document.getElementById('postTitle').value.trim();
  const content = document.getElementById('postContent').value.trim();
  const errBox = document.getElementById('postFormError');
  try {
    await api('/api/posts/' + id, { method: 'PUT', body: JSON.stringify({ title, content }) });
    renderPostDetail(id);
  } catch (e) {
    errBox.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
  }
}

async function deletePost(id) {
  if (!confirm('Delete this post? This cannot be undone.')) return;
  try {
    await api('/api/posts/' + id, { method: 'DELETE' });
    renderPostList();
  } catch (e) {
    alert(e.message);
  }
}

/* ---------------- POST DETAIL + COMMENTS VIEW ---------------- */
async function renderPostDetail(id) {
  const app = document.getElementById('app');
  app.innerHTML = '<div class="empty-state">Loading...</div>';
  let post;
  try {
    post = await api('/api/posts/' + id);
  } catch (e) {
    app.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
    return;
  }
  const isOwner = currentUser && currentUser.id === post.author_id;
  app.innerHTML = \`
    <div class="back-link" onclick="renderPostList()">&larr; Back to posts</div>
    <div class="card">
      <h2>\${escapeHtml(post.title)}</h2>
      <div class="post-meta">by \${escapeHtml(post.author)} · \${formatDate(post.created_at)}\${post.updated_at !== post.created_at ? ' · edited' : ''}</div>
      <div class="post-excerpt">\${escapeHtml(post.content)}</div>
      \${isOwner ? \`
        <div class="post-actions">
          <button class="btn-secondary" onclick='renderEditPost(\${JSON.stringify(post).replace(/'/g, "&apos;")})'>Edit</button>
          <button class="btn-danger" onclick="deletePost(\${post.id})">Delete</button>
        </div>\` : ''}
    </div>

    <div class="card">
      <h3>Comments (\${post.comments.length})</h3>
      <div id="commentError"></div>
      \${currentUser ? \`
        <textarea id="commentInput" placeholder="Write a comment..." style="min-height:60px;"></textarea>
        <button class="btn-primary" onclick="submitComment(\${post.id})">Post Comment</button>
      \` : \`<p class="post-meta"><span style="cursor:pointer;color:var(--primary);font-weight:600;" onclick="renderAuth()">Login</span> to leave a comment.</p>\`}

      <div id="commentsList" style="margin-top:14px;">
        \${post.comments.length === 0 ? '<p class="post-meta">No comments yet. Be the first!</p>' :
          post.comments.map(c => \`
            <div class="comment">
              <div class="comment-meta">
                <span><strong>\${escapeHtml(c.author)}</strong> · \${formatDate(c.created_at)}</span>
                \${currentUser && currentUser.id === c.author_id ? \`<button class="btn-ghost" style="padding:2px 8px;font-size:12px;" onclick="deleteComment(\${c.id}, \${post.id})">Delete</button>\` : ''}
              </div>
              <div class="comment-content">\${escapeHtml(c.content)}</div>
            </div>
          \`).join('')}
      </div>
    </div>
  \`;
}

async function submitComment(postId) {
  const input = document.getElementById('commentInput');
  const content = input.value.trim();
  const errBox = document.getElementById('commentError');
  if (!content) { errBox.innerHTML = '<div class="error-msg">Comment cannot be empty.</div>'; return; }
  try {
    await api('/api/posts/' + postId + '/comments', { method: 'POST', body: JSON.stringify({ content }) });
    renderPostDetail(postId);
  } catch (e) {
    errBox.innerHTML = \`<div class="error-msg">\${escapeHtml(e.message)}</div>\`;
  }
}

async function deleteComment(commentId, postId) {
  if (!confirm('Delete this comment?')) return;
  try {
    await api('/api/comments/' + commentId, { method: 'DELETE' });
    renderPostDetail(postId);
  } catch (e) {
    alert(e.message);
  }
}

/* ---------------- INIT ---------------- */
async function init() {
  try {
    const { user } = await api('/api/me');
    currentUser = user;
  } catch (e) { currentUser = null; }
  renderNav();
  renderPostList();
}

init();
</script>
</body>
</html>`);
});

/* ============================================================
   START SERVER
   ============================================================ */
app.listen(PORT, () => {
  console.log(`✅ Blog Platform running at http://localhost:${PORT}`);
});