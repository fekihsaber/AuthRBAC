const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const { v4: uuidv4 } = require('uuid');
const authorize = require('./authorize');
require('dotenv').config();
const axios = require('axios');

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET;
const userDB = [];
const otpDB = {};

// ================= REGISTER =================
app.post('/register', async (req, res) => {
    const { email, password, role } = req.body;

    const userExists = userDB.find(u => u.email === email);
    if (userExists) {
        return res.status(400).json({ message: 'User already exists' });
    }

    if (!password || password.length < 8) {
        return res.status(400).json({ message: 'Password must be at least 8 characters' });
    }

    const hashedPassword = await bcrypt.hash(password, 10);

    const newUser = {
        id: uuidv4(),
        email,
        password: hashedPassword,
        role: role || 'user'
    };

    userDB.push(newUser);

    res.status(201).json({
        message: 'User registered successfully',
        sub: newUser.id
    });
});

// ================= LOGIN =================
app.post('/login', async (req, res) => {
    const { email, password } = req.body;

    const user = userDB.find(u => u.email === email);
    if (!user) {
        return res.status(400).json({ error: 'User not found' });
    }

    const validPassword = await bcrypt.compare(password, user.password);
    if (!validPassword) {
        return res.status(400).json({ error: 'Invalid password' });
    }

    res.status(200).json({
        message: 'Correct password. Ask for OTP code to proceed',
        sub: user.id
    });
});

// ================= SEND OTP =================
app.post('/send-otp', async (req, res) => {
    const { sub } = req.body;

    const user = userDB.find(u => u.id === sub);
    if (!user) {
        return res.status(400).json({ error: 'User not found' });
    }

    const otp = Math.floor(100000 + Math.random() * 900000).toString();
    otpDB[sub] = otp;

    try {
        await axios.post('https://api.brevo.com/v3/smtp/email', {
            sender: {
                name: process.env.BREVO_SENDER_NAME || 'LabAuth',
                email: process.env.BREVO_SENDER_EMAIL
            },
            to: [{ email: user.email }],
            subject: 'Your OTP Code',
            htmlContent: `
                <h3>Detected Connexion</h3>
                <p>Bonjour</p>
                <p>Here is your code: <strong>${otp}</strong></p>
                <p>This code will expire soon. Do not share it.</p>
            `
        }, {
            headers: {
                'accept': 'application/json',
                'content-type': 'application/json',
                'api-key': process.env.BREVO_API_KEY
            }
        });

        console.log(`[MFA] Email sent to ${user.email}`);
        res.status(200).json({ message: 'Success: Check your inbox' });

    } catch (error) {
        console.error('Error sending email:', error.response ? error.response.data : error.message);
        res.status(500).json({ error: 'Failed to send OTP email' });
    }
});

app.post('/verify-otp', (req, res) => {
    const { sub, otp } = req.body;

    const user = userDB.find(u => u.id === sub);
    if (!user) {
        return res.status(400).json({ error: 'User not found' });
    }

    if (otpDB[sub] === otp) {
        delete otpDB[sub];

        const token = jwt.sign(
            { sub: user.id, role: user.role },
            JWT_SECRET,
            { expiresIn: '1h' }
        );

        return res.status(200).json({
            message: 'OTP verified. Here is your token',
            token
        });
    } else {
        return res.status(400).json({ error: 'Invalid OTP or Expired' });
    }
});

app.get('/admin', authorize('admin'), (req, res) => {
    res.status(200).json({ message: 'Welcome to the admin area!' });
});

app.listen(3000, () => {
    console.log('Server is running on port 3000');
});