const express = require('express');
const bcrypt = require('bcryptjs');
const db = require('../db');
const { wrap } = require('./middleware');

const router = express.Router();

router.get('/login', (req, res) => {
  if (req.session.user) return res.redirect('/');
  res.render('login', { title: 'Login', error: null, username: '' });
});

router.post('/login', wrap(async (req, res) => {
  const username = typeof req.body.username === 'string' ? req.body.username.trim().toLowerCase() : '';
  const password = typeof req.body.password === 'string' ? req.body.password : '';
  let row = null;
  try {
    row = await db.one(
      `SELECT u.username, u.password_hash, u.role, u.analyst_id, a.full_name
       FROM app_user u LEFT JOIN analyst a ON a.analyst_id = u.analyst_id
       WHERE u.username = :u`, { u: username }, username);
  } catch {
    return res.render('login', { title: 'Login', error: 'Sign-in is unavailable because the database could not be reached.', username });
  }
  if (!row || Buffer.byteLength(password) > 72 || !bcrypt.compareSync(password, row.password_hash)) {
    return res.render('login', { title: 'Login', error: 'Wrong username or password.', username });
  }
  await new Promise((resolve, reject) => req.session.regenerate((error) => error ? reject(error) : resolve()));
  req.session.user = {
    username: row.username,
    role: row.role,
    analystId: row.analyst_id,
    name: row.full_name || row.username,
  };
  res.redirect('/');
}));

router.post('/logout', wrap(async (req, res) => {
  await new Promise((resolve, reject) => req.session.destroy(error => error ? reject(error) : resolve()));
  res.clearCookie('connect.sid');
  res.redirect('/login');
}));

module.exports = router;
