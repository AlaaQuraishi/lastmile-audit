const express = require('express');
const cors = require('cors');
const rateLimit = require('express-rate-limit');
const jwt = require('jsonwebtoken');
const Stripe = require('stripe');
const OpenAI = require('openai');
const { z } = require('zod');
const { db, pool, products } = require('./db');

const app = express();
const stripe = Stripe(process.env.STRIPE_SECRET_KEY);
const openai = new OpenAI({ apiKey: process.env.OPENAI_API_KEY });
app.use(cors({ origin: ['https://shop.example.com'], credentials: true }));
app.use('/api/', rateLimit({ windowMs: 60_000, limit: 60 }));

function requireUser(req, res, next) {
  try {
    req.user = jwt.verify(req.headers.authorization.split(' ')[1], process.env.JWT_PUBLIC_KEY, { algorithms: ['RS256'] });
    next();
  } catch { res.sendStatus(401); }
}

app.post('/api/stripe-events', express.raw({ type: 'application/json' }), async (req, res) => {
  const event = stripe.webhooks.constructEvent(req.body, req.headers['stripe-signature'], process.env.STRIPE_WEBHOOK_SECRET);
  await db.collection('events').doc(event.id).create({ type: event.type });
  res.sendStatus(200);
});

app.use(express.json());
const CheckoutInput = z.object({ productId: z.string(), qty: z.number().int().min(1).max(10) });

app.post('/api/checkout', requireUser, async (req, res) => {
  const { productId, qty } = CheckoutInput.parse(req.body);
  const product = await products.get(productId);
  const session = await stripe.checkout.sessions.create({
    line_items: [{ price: product.stripePriceId, quantity: qty }], mode: 'payment', client_reference_id: req.user.sub,
  });
  res.json({ url: session.url });
});

const Profile = z.object({ displayName: z.string().max(80) }).strict();
app.put('/api/profile', requireUser, async (req, res) => {
  const { displayName } = Profile.parse(req.body);
  await db.collection('users').doc(req.user.sub).update({ displayName });
  res.json({ ok: true });
});

app.get('/api/search', async (req, res) => {
  const q = String(req.query.q || '').slice(0, 100);
  res.json(await pool.query('SELECT id, name FROM products WHERE name ILIKE $1', [`%${q}%`]));
});

app.post('/api/chat', requireUser, async (req, res) => {
  const text = z.string().max(2000).parse(req.body.text);
  const out = await openai.chat.completions.create({
    model: 'gpt-4o-mini', max_tokens: 400,
    messages: [{ role: 'system', content: 'You are a shop assistant.' }, { role: 'user', content: text }],
  });
  res.json({ reply: out.choices[0].message.content });
});

app.listen(3000);
