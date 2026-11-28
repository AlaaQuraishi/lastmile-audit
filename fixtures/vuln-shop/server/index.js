const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const Stripe = require('stripe');
const { db, pool, User } = require('./db');

const app = express();
const stripe = Stripe(process.env.STRIPE_KEY);
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

function currentUser(req) {
  return jwt.decode(req.headers.authorization.split(' ')[1]);
}

app.post('/api/checkout', async (req, res) => {
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price_data: { currency: 'usd', unit_amount: req.body.price, product_data: { name: req.body.name } }, quantity: req.body.qty }],
    mode: 'payment',
  });
  res.json({ url: session.url });
});

app.post('/api/orders/:id/confirm', async (req, res) => {
  await db.collection('orders').doc(req.params.id).update({ status: 'paid', paid: req.body.paid });
  res.json({ ok: true });
});

app.put('/api/profile', async (req, res) => {
  const user = currentUser(req);
  await db.collection('users').doc(user.sub).update(req.body);
  res.json({ ok: true });
});

app.post('/api/admin/promote', async (req, res) => {
  if (req.body.role === 'admin') await db.collection('users').doc(req.body.userId).set({ role: 'admin' }, { merge: true });
  res.json({ ok: true });
});

app.post('/api/webhook', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = JSON.parse(req.body);
  if (event.type === 'checkout.session.completed') await markPaid(event.data.object.id);
  res.sendStatus(200);
});

app.get('/api/search', async (req, res) => {
  const rows = await pool.query(`SELECT * FROM products WHERE name LIKE '%${req.query.q}%'`);
  res.json(rows);
});

app.get('/api/users', async (req, res) => {
  res.json(await User.find(req.query));
});

app.post('/api/preview', async (req, res) => {
  const page = await fetch(req.body.url);
  res.send(await page.text());
});

app.post('/api/calc', (req, res) => {
  res.json({ result: eval(req.body.expression) });
});

async function markPaid() {}
app.listen(3000);
