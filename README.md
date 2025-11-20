# Passkey Demo

A working demonstration of Passkey (WebAuthn) authentication using Cloudflare Workers, D1 database, and Hono framework.

## Features

- ✅ Passkey registration (create credentials)
- ✅ Passkey authentication (login with credentials)
- ✅ Platform authenticator support (Windows Hello, TouchID, FaceID)
- ✅ Cloudflare D1 database for credential storage
- ✅ Base64URL encoding (WebAuthn standard)

## Tech Stack

- **Runtime**: Cloudflare Workers
- **Framework**: Hono
- **Database**: Cloudflare D1
- **WebAuthn**: @simplewebauthn/server & @simplewebauthn/browser

## Setup

### 1. Install Dependencies

```bash
npm install
```

### 2. Create D1 Database

```bash
wrangler d1 create passkey-demo-db
```

Copy the `database_id` from the output.

### 3. Configure wrangler.toml

Copy the example configuration:

```bash
cp wrangler.example.toml wrangler.toml
```

Edit `wrangler.toml` and update:
- `database_id`: Your D1 database ID from step 2
- `RP_ID`: Your domain (e.g., `example.com` or `localhost` for local dev)
- `ORIGIN`: Your full origin URL (e.g., `https://example.com` or `http://localhost:8787`)

### 4. Apply Database Schema

```bash
# For local development
wrangler d1 execute passkey-demo-db --local --file=schema.sql

# For production
wrangler d1 execute passkey-demo-db --remote --file=schema.sql
```

## Development

Start the local development server:

```bash
npm run dev
```

Open http://localhost:8787 in your browser.

## Deployment

Deploy to Cloudflare Workers:

```bash
npm run deploy
```

> **Important**: After deployment, update `RP_ID` and `ORIGIN` in `wrangler.toml` to match your production domain.

## Usage

1. **Register**: Enter a username and click "Register New Passkey"
2. **Authenticate**: Follow your device's prompt (Windows Hello, TouchID, etc.)
3. **Login**: Enter the same username and click "Login with Passkey"

## How It Works

### Registration Flow
1. Client requests registration options from server
2. Server generates challenge and returns options
3. Client calls WebAuthn API to create credential
4. Server verifies and stores credential in D1

### Authentication Flow
1. Client requests authentication options from server
2. Server generates challenge and returns allowed credentials
3. Client calls WebAuthn API to sign challenge
4. Server verifies signature and authenticates user

## Security Notes

- Credentials are stored with Base64URL encoding (WebAuthn standard)
- Challenge-based authentication prevents replay attacks
- Counter validation detects cloned authenticators
- Origin and RP ID validation prevents phishing

## License

MIT

## Resources

- [WebAuthn Guide](https://webauthn.guide/)
- [SimpleWebAuthn Documentation](https://simplewebauthn.dev/)
- [Cloudflare Workers](https://workers.cloudflare.com/)
- [Cloudflare D1](https://developers.cloudflare.com/d1/)
