# JWT Auth Server for React Native

Node.js authentication server with JWT access + refresh token flow, designed to work with a React Native client.

## Architecture

**Two-token system:**
- **Access token** (short-lived, 15 min) — sent with every API request in `Authorization` header
- **Refresh token** (long-lived, 7 days) — used only to obtain new access tokens

**Why two tokens?** Access tokens are exposed on every request. Keeping them short-lived limits damage if stolen. Refresh tokens are sent rarely, stored in the DB, and can be individually revoked.

**Refresh token rotation:** every time a refresh token is used, it's replaced with a new one. The old one becomes invalid. If an attacker steals a refresh token and uses it, the legitimate user's next refresh will fail — a strong signal of compromise. In that case, the server revokes all tokens for that user.

## Setup

```bash
cd jwt-auth-server
npm install
cp .env.example .env
# Edit .env and set strong JWT secrets:
# node -e "console.log(require('crypto').randomBytes(64).toString('hex'))"
npm run dev
```

Requires MongoDB running locally (or update `MONGODB_URI`).

## API Endpoints

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/api/auth/register` | No | Create account, returns token pair |
| POST | `/api/auth/login` | No | Authenticate, returns token pair |
| POST | `/api/auth/refresh` | Refresh token | Get new token pair |
| POST | `/api/auth/logout` | Refresh token | Revoke refresh token for this device |
| POST | `/api/auth/logout-all` | Access token | Revoke all refresh tokens |
| GET | `/api/users/me` | Access token | Get current user profile |

### Request/Response examples

**Login**
```json
POST /api/auth/login
{ "username": "john", "password": "secret123" }

// Response
{
  "user": { "id": "...", "username": "john", "email": "john@example.com" },
  "accessToken": "eyJhbGc...",
  "refreshToken": "eyJhbGc..."
}
```

**Refresh**
```json
POST /api/auth/refresh
{ "refreshToken": "eyJhbGc..." }

// Response - note BOTH tokens are new (rotation)
{ "accessToken": "eyJhbGc...", "refreshToken": "eyJhbGc..." }
```

## React Native Client

See `client-example/api.js`. Install dependencies in your RN project:

```bash
npm install axios expo-secure-store
```

Usage:

```javascript
import { authAPI, setOnAuthFailure } from './api';

// In your app root, handle auth failures (e.g., redirect to login)
setOnAuthFailure(() => {
  navigation.reset({ index: 0, routes: [{ name: 'Login' }] });
});

// Login
await authAPI.login('john', 'secret123');

// All subsequent API calls auto-attach the access token
// and auto-refresh on 401
const user = await authAPI.getCurrentUser();

// Logout
await authAPI.logout();
```

## Security Notes

- Tokens are stored in `expo-secure-store` (iOS Keychain / Android Keystore), not AsyncStorage
- Passwords are hashed with bcrypt (12 rounds)
- Rate limiting on auth endpoints (10 attempts per 15 min)
- Helmet.js for security headers
- Refresh tokens stored in DB allow server-side revocation
- Token reuse detection: if a revoked refresh token is used, all tokens for that user are invalidated

## Production Checklist

- [ ] Use strong random secrets for `JWT_ACCESS_SECRET` and `JWT_REFRESH_SECRET`
- [ ] Enable HTTPS (never send tokens over HTTP)
- [ ] Restrict CORS to your app's domain
- [ ] Set up proper logging and monitoring
- [ ] Add input validation (e.g., joi or zod)
- [ ] Consider email verification flow
- [ ] Add password reset endpoint
- [ ] Set up MongoDB indexes and backups
