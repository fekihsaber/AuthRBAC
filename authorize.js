const jwt = require('jsonwebtoken');
require('dotenv').config();

const JWT_SECRET = process.env.JWT_SECRET;

function authorize(requiredRole) {
  return (req, res, next) => {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Access Denied. Missing token' });
    }

    const token = authHeader.split(' ')[1];

    try {
      const decodedPayload = jwt.verify(token, JWT_SECRET);

      if (decodedPayload.role !== requiredRole) {
        return res.status(403).json({ error: 'Forbidden: Insufficient permissions' });
      }

      req.user = decodedPayload;
      next();

    } catch (error) {
      return res.status(401).json({ error: 'Invalid token' });
    }
  };
}

module.exports = authorize;