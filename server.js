const express = require('express');
const session = require('express-session');
const bcrypt = require('bcrypt');
const db = require('./db');
const path = require('path');
require('dotenv').config();

const app = express();

app.use(express.json({ limit: '10mb' })); // allow larger image payloads
app.use(express.static('public'));
app.use(session({
  secret: process.env.SESSION_SECRET || 'secret',
  resave: false,
  saveUninitialized: false,
  cookie: { secure: false, maxAge: 3600000 }
}));

// ---------- Helper: ensure default admin exists ----------
async function ensureAdmin() {
  const adminEmail = 'xm@gmail.com';
  const adminPassword = 'gox.123';
  const [rows] = await db.query('SELECT * FROM users WHERE email = ?', [adminEmail]);
  if (rows.length === 0) {
    const hashed = await bcrypt.hash(adminPassword, 10);
    await db.query(
      'INSERT INTO users (email, password, full_name, role) VALUES (?, ?, ?, ?)',
      [adminEmail, hashed, 'XM Barker Admin', 'admin']
    );
    console.log('Default admin created');
  }
}

// Auth middleware
function isAuthenticated(req, res, next) {
  if (req.session.userId) return next();
  res.status(401).json({ error: 'Unauthorized' });
}
function isAdmin(req, res, next) {
  if (req.session.role === 'admin') return next();
  res.status(403).json({ error: 'Forbidden' });
}

// ---------- Auth Routes ----------
app.post('/api/register', async (req, res) => {
  const { full_name, email, password, phone, address } = req.body;
  if (!full_name || !email || !password) return res.status(400).json({ error: 'Missing fields' });
  try {
    const hashed = await bcrypt.hash(password, 10);
    await db.query(
      'INSERT INTO users (full_name, email, password, phone, address, role) VALUES (?, ?, ?, ?, ?, ?)',
      [full_name, email, hashed, phone || '', address || '', 'customer']
    );
    res.status(201).json({ message: 'Registration successful' });
  } catch (err) {
    if (err.code === 'ER_DUP_ENTRY') return res.status(400).json({ error: 'Email already exists' });
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
  try {
    const [rows] = await db.query('SELECT * FROM users WHERE email = ?', [email]);
    if (rows.length === 0) return res.status(401).json({ error: 'Invalid credentials' });
    const user = rows[0];
    const match = await bcrypt.compare(password, user.password);
    if (!match) return res.status(401).json({ error: 'Invalid credentials' });
    req.session.userId = user.id;
    req.session.role = user.role;
    req.session.userName = user.full_name;
    res.json({ role: user.role, name: user.full_name });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

app.post('/api/logout', (req, res) => {
  req.session.destroy();
  res.json({ message: 'Logged out' });
});

app.get('/api/me', (req, res) => {
  if (req.session.userId) {
    res.json({ userId: req.session.userId, role: req.session.role, name: req.session.userName });
  } else {
    res.status(401).json({ error: 'Not logged in' });
  }
});

// ---------- PRODUCTS (with image) ----------
app.get('/api/products', async (req, res) => {
  try {
    let { minPrice, maxPrice, category, minQuantity, sortBy, sortOrder } = req.query;
    let sql = `SELECT * FROM products WHERE 1=1`;
    const params = [];
    if (minPrice) { sql += ` AND price >= ?`; params.push(minPrice); }
    if (maxPrice) { sql += ` AND price <= ?`; params.push(maxPrice); }
    if (category) { sql += ` AND category LIKE ?`; params.push(`%${category}%`); }
    if (minQuantity) { sql += ` AND quantity >= ?`; params.push(minQuantity); }
    if (sortBy && ['price','name','quantity'].includes(sortBy)) {
      const order = sortOrder === 'desc' ? 'DESC' : 'ASC';
      sql += ` ORDER BY ${sortBy} ${order}`;
    }
    const [rows] = await db.query(sql, params);
    res.json(rows);
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.post('/api/products', isAuthenticated, isAdmin, async (req, res) => {
  const { name, category, price, quantity, image } = req.body;
  if (!name || !category || price === undefined || quantity === undefined) return res.status(400).json({ error: 'Missing fields' });
  try {
    const [result] = await db.query(
      'INSERT INTO products (name, category, price, quantity, image) VALUES (?, ?, ?, ?, ?)',
      [name, category, price, quantity, image || null]
    );
    res.status(201).json({ id: result.insertId });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.put('/api/products/:id', isAuthenticated, isAdmin, async (req, res) => {
  const { quantity, image } = req.body;
  if (quantity === undefined && image === undefined) return res.status(400).json({ error: 'No data to update' });
  let updates = [];
  let params = [];
  if (quantity !== undefined) { updates.push('quantity = ?'); params.push(quantity); }
  if (image !== undefined) { updates.push('image = ?'); params.push(image); }
  params.push(req.params.id);
  try {
    await db.query(`UPDATE products SET ${updates.join(', ')} WHERE id = ?`, params);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

app.delete('/api/products/:id', isAuthenticated, isAdmin, async (req, res) => {
  try {
    await db.query('DELETE FROM products WHERE id = ?', [req.params.id]);
    res.json({ success: true });
  } catch (err) { res.status(500).json({ error: err.message }); }
});

// ---------- CUSTOMERS (users) ----------
app.get('/api/users', isAuthenticated, isAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT id, full_name, email, phone, address, role, created_at FROM users WHERE role = "customer"');
  res.json(rows);
});

app.post('/api/users', isAuthenticated, isAdmin, async (req, res) => {
  const { full_name, email, password, phone, address } = req.body;
  if (!full_name || !email || !password) return res.status(400).json({ error: 'Missing' });
  const hashed = await bcrypt.hash(password, 10);
  await db.query('INSERT INTO users (full_name, email, password, phone, address, role) VALUES (?, ?, ?, ?, ?, "customer")', [full_name, email, hashed, phone, address]);
  res.status(201).json({ success: true });
});

app.delete('/api/users/:id', isAuthenticated, isAdmin, async (req, res) => {
  await db.query('DELETE FROM users WHERE id = ? AND role = "customer"', [req.params.id]);
  res.json({ success: true });
});

// ---------- ORDERS ----------
app.post('/api/orders', isAuthenticated, async (req, res) => {
  const { items } = req.body;
  const userId = req.session.userId;
  if (!items || !items.length) return res.status(400).json({ error: 'No items' });
  const connection = await db.getConnection();
  try {
    await connection.beginTransaction();
    let totalAmount = 0;
    const orderItems = [];
    for (let item of items) {
      const [rows] = await connection.query('SELECT price, quantity FROM products WHERE id = ?', [item.product_id]);
      if (!rows.length) throw new Error(`Product ${item.product_id} not found`);
      const product = rows[0];
      if (product.quantity < item.quantity) throw new Error(`Insufficient stock`);
      totalAmount += product.price * item.quantity;
      orderItems.push({ ...item, unit_price: product.price });
    }
    const [orderRes] = await connection.query('INSERT INTO orders (user_id, total_amount, status) VALUES (?, ?, ?)', [userId, totalAmount, 'pending']);
    const orderId = orderRes.insertId;
    for (let item of orderItems) {
      await connection.query('INSERT INTO order_items (order_id, product_id, quantity, unit_price) VALUES (?, ?, ?, ?)', [orderId, item.product_id, item.quantity, item.unit_price]);
      await connection.query('UPDATE products SET quantity = quantity - ? WHERE id = ?', [item.quantity, item.product_id]);
    }
    await connection.commit();
    res.status(201).json({ orderId });
  } catch (err) {
    await connection.rollback();
    res.status(500).json({ error: err.message });
  } finally {
    connection.release();
  }
});

app.get('/api/orders', isAuthenticated, async (req, res) => {
  if (req.session.role === 'admin') {
    const [rows] = await db.query(`
      SELECT o.*, u.full_name as customer_name 
      FROM orders o 
      JOIN users u ON o.user_id = u.id 
      ORDER BY order_date DESC
    `);
    return res.json(rows);
  } else {
    const [rows] = await db.query('SELECT * FROM orders WHERE user_id = ? ORDER BY order_date DESC', [req.session.userId]);
    return res.json(rows);
  }
});

app.get('/api/orders/:id', isAuthenticated, async (req, res) => {
  const [rows] = await db.query('SELECT * FROM orders WHERE id = ?', [req.params.id]);
  if (rows.length) res.json(rows[0]);
  else res.status(404).json({ error: 'Order not found' });
});

app.put('/api/orders/:id/status', isAuthenticated, isAdmin, async (req, res) => {
  const { status } = req.body;
  if (!['pending','shipped','delivered'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  await db.query('UPDATE orders SET status = ? WHERE id = ?', [status, req.params.id]);
  res.json({ success: true });
});

app.get('/api/orders/customer/:userId', isAuthenticated, async (req, res) => {
  if (req.session.role !== 'admin' && req.session.userId != req.params.userId) return res.status(403).json({ error: 'Forbidden' });
  const [rows] = await db.query('SELECT * FROM orders WHERE user_id = ? ORDER BY order_date DESC', [req.params.userId]);
  res.json(rows);
});

app.get('/api/orders/:id/items', isAuthenticated, async (req, res) => {
  const [rows] = await db.query(`
    SELECT oi.*, p.name as product_name
    FROM order_items oi
    JOIN products p ON oi.product_id = p.id
    WHERE oi.order_id = ?
  `, [req.params.id]);
  res.json(rows);
});

// ---------- REPORTS (only admin) ----------
app.get('/api/reports/sales', isAuthenticated, isAdmin, async (req, res) => {
  const [rows] = await db.query(`
    SELECT p.name AS product_name, SUM(oi.quantity) AS total_quantity, SUM(oi.quantity * oi.unit_price) AS revenue
    FROM order_items oi
    JOIN products p ON oi.product_id = p.id
    JOIN orders o ON oi.order_id = o.id
    WHERE o.status = 'delivered'
    GROUP BY p.id
  `);
  res.json(rows);
});

app.get('/api/reports/inventory', isAuthenticated, isAdmin, async (req, res) => {
  const [rows] = await db.query('SELECT id, name, category, quantity FROM products ORDER BY quantity ASC');
  res.json(rows);
});

// Start server
ensureAdmin().then(() => {
  const PORT = process.env.PORT || 3001;
  app.listen(PORT, () => console.log(`Server on http://localhost:${PORT}`));
});