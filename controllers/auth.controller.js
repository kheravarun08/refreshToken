const User = require('../models/User');
const {
  generateTokenPair,
  verifyRefreshToken,
  getRefreshTokenExpiry,
} = require('../utils/tokens');

/**
 * POST /api/auth/register
 * Create new user account and issue token pair
 */
exports.register = async (req, res, next) => {
  try {
    const { username, email, password } = req.body;

    if (!username || !email || !password) {
      return res.status(400).json({
        error: 'Username, email, and password are required',
      });
    }

    // Check for existing user
    const existing = await User.findOne({ $or: [{ email }, { username }] });
    if (existing) {
      return res.status(409).json({
        error: 'User with that email or username already exists',
      });
    }

    const user = await User.create({ username, email, password });
    const { accessToken, refreshToken } = generateTokenPair(user);

    // Store refresh token in DB for revocation capability
    user.refreshTokens.push({
      token: refreshToken,
      deviceInfo: req.headers['user-agent'] || 'unknown',
      expiresAt: getRefreshTokenExpiry(),
    });
    await user.save();

    res.status(201).json({
      user: { id: user._id, username: user.username, email: user.email },
      accessToken,
      refreshToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * POST /api/auth/login
 * Authenticate user and issue token pair
 */
exports.login = async (req, res, next) => {
  try {
    const { username, password } = req.body;

    if (!username || !password) {
      return res.status(400).json({
        error: 'Username and password are required',
      });
    }

    // Accept either username or email in the username field
    const user = await User.findOne({
      $or: [{ username }, { email: username.toLowerCase() }],
    }).select('+password');

    if (!user || !(await user.comparePassword(password))) {
      return res.status(401).json({ error: 'Invalid credentials' });
    }

    const { accessToken, refreshToken } = generateTokenPair(user);

    // Clean expired tokens and add new one
    user.cleanExpiredTokens();
    user.refreshTokens.push({
      token: refreshToken,
      deviceInfo: req.headers['user-agent'] || 'unknown',
      expiresAt: getRefreshTokenExpiry(),
    });
    await user.save();

    res.json({
      user: { id: user._id, username: user.username, email: user.email },
      accessToken,
      refreshToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * POST /api/auth/refresh
 * Exchange a valid refresh token for a new token pair
 * Implements refresh token rotation: old refresh token is invalidated
 */
exports.refresh = async (req, res, next) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token required' });
    }

    // Verify signature and expiry
    let decoded;
    try {
      decoded = verifyRefreshToken(refreshToken);
    } catch (err) {
      return res.status(401).json({ error: 'Invalid or expired refresh token' });
    }

    const user = await User.findById(decoded.userId);
    if (!user) {
      return res.status(401).json({ error: 'User not found' });
    }

    // Check token exists in DB (not revoked)
    const tokenIndex = user.refreshTokens.findIndex(
      (rt) => rt.token === refreshToken
    );

    if (tokenIndex === -1) {
      // Token not found in DB - possible reuse attack
      // Revoke ALL refresh tokens for this user as a safety measure
      user.refreshTokens = [];
      await user.save();
      return res.status(401).json({
        error: 'Refresh token has been revoked. Please log in again.',
      });
    }

    // Rotate: generate new pair and replace old refresh token
    const tokens = generateTokenPair(user);
    user.refreshTokens.splice(tokenIndex, 1);
    user.refreshTokens.push({
      token: tokens.refreshToken,
      deviceInfo: req.headers['user-agent'] || 'unknown',
      expiresAt: getRefreshTokenExpiry(),
    });

    user.cleanExpiredTokens();
    await user.save();

    res.json({
      accessToken: tokens.accessToken,
      refreshToken: tokens.refreshToken,
    });
  } catch (error) {
    next(error);
  }
};

/**
 * POST /api/auth/logout
 * Revoke the refresh token for this device
 */
exports.logout = async (req, res, next) => {
  try {
    const { refreshToken } = req.body;

    if (!refreshToken) {
      return res.status(400).json({ error: 'Refresh token required' });
    }

    try {
      const decoded = verifyRefreshToken(refreshToken);
      const user = await User.findById(decoded.userId);

      if (user) {
        user.refreshTokens = user.refreshTokens.filter(
          (rt) => rt.token !== refreshToken
        );
        await user.save();
      }
    } catch (err) {
      // Token invalid - still return success, nothing to revoke
    }

    res.json({ message: 'Logged out successfully' });
  } catch (error) {
    next(error);
  }
};

/**
 * POST /api/auth/logout-all
 * Revoke ALL refresh tokens for the user (logout from all devices)
 * Requires valid access token
 */
exports.logoutAll = async (req, res, next) => {
  try {
    const user = await User.findById(req.user.userId);
    if (!user) return res.status(404).json({ error: 'User not found' });

    user.refreshTokens = [];
    await user.save();

    res.json({ message: 'Logged out from all devices' });
  } catch (error) {
    next(error);
  }
};
