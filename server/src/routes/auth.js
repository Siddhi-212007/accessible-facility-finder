const router = require('express').Router();
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const { z } = require('zod');
const User = require('../models/User');

const loginSchema = z.object({
  email: z.string().email().toLowerCase(),
  password: z.string().min(8).max(72)
});
const signupSchema = loginSchema.extend({ name: z.string().min(2) });

const cookie = {
  httpOnly: true,
  sameSite: 'lax',
  secure: process.env.NODE_ENV === 'production'
};

function sendToken(res, user) {
  const token = jwt.sign({ id: user.id }, process.env.JWT_SECRET, { expiresIn: '1d' });
  res.cookie('token', token, { ...cookie, maxAge: 86400000 });
  res.json({ name: user.name, role: user.role });
}

router.post('/register', async (req, res) => {
  const data = signupSchema.safeParse(req.body);
  if (!data.success) return res.status(400).json({ error: 'Invalid input' });
  const { name, email, password } = data.data;
  if (await User.findOne({ email })) return res.status(409).json({ error: 'Email already used' });
  const passwordHash = await bcrypt.hash(password, 10);
  const user = await User.create({ name, email, passwordHash });
  sendToken(res, user);
});

router.post('/login', async (req, res) => {
  const data = loginSchema.safeParse(req.body);
  if (!data.success) return res.status(400).json({ error: 'Invalid input' });
  const user = await User.findOne({ email: data.data.email });
  if (!user || !(await bcrypt.compare(data.data.password, user.passwordHash))) {
    return res.status(401).json({ error: 'Wrong email or password' });
  }
  sendToken(res, user);
});

router.post('/logout', (req, res) => res.clearCookie('token', cookie).json({ ok: true }));

module.exports = router;