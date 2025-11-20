import { Hono } from 'hono';
import { serveStatic } from 'hono/cloudflare-workers';
import {
    generateRegistrationOptions,
    verifyRegistrationResponse,
    generateAuthenticationOptions,
    verifyAuthenticationResponse,
} from '@simplewebauthn/server';
import { Database } from './db';

// Base64URL encoding utilities for Workers runtime (WebAuthn standard)
function uint8ArrayToBase64URL(bytes: Uint8Array): string {
    const binString = Array.from(bytes, (byte) => String.fromCodePoint(byte)).join('');
    const base64 = btoa(binString);
    // Convert to Base64URL: replace + with -, / with _, and remove padding =
    return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function base64URLToUint8Array(base64url: string): Uint8Array {
    // Convert Base64URL to standard Base64
    let base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    // Add padding if needed
    while (base64.length % 4) {
        base64 += '=';
    }
    const binString = atob(base64);
    return Uint8Array.from(binString, (m) => m.codePointAt(0)!);
}

type Bindings = {
    DB: D1Database;
    RP_ID: string;
    RP_NAME: string;
    ORIGIN: string;
};

const app = new Hono<{ Bindings: Bindings }>();

app.get('/', async (c) => {
    return c.html(`
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Passkey Demo</title>
    <script src="https://unpkg.com/@simplewebauthn/browser/dist/bundle/index.umd.min.js"></script>
    <style>
        body { font-family: system-ui, sans-serif; max-width: 600px; margin: 2rem auto; padding: 0 1rem; }
        .container { display: flex; flex-direction: column; gap: 1rem; }
        input, button { padding: 0.5rem; font-size: 1rem; }
        #status { margin-top: 1rem; padding: 1rem; border-radius: 4px; }
        .success { background-color: #d4edda; color: #155724; }
        .error { background-color: #f8d7da; color: #721c24; }
    </style>
</head>
<body>
    <h1>Passkey Demo</h1>
    <div class="container">
        <input type="text" id="username" placeholder="Username">
        <button id="registerBtn">Register New Passkey</button>
        <button id="loginBtn">Login with Passkey</button>
    </div>
    <div id="status"></div>

    <script>
        const { startRegistration, startAuthentication } = SimpleWebAuthnBrowser;
        const statusDiv = document.getElementById('status');
        const usernameInput = document.getElementById('username');

        function showStatus(message, type) {
            statusDiv.textContent = message;
            statusDiv.className = type;
        }

        document.getElementById('registerBtn').addEventListener('click', async () => {
            const username = usernameInput.value;
            if (!username) return showStatus('Please enter a username', 'error');

            try {
                // 1. Get options from server
                const resp = await fetch('/api/register/options', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username })
                });
                const options = await resp.json();

                // 2. Pass options to browser authenticator
                let attResp;
                try {
                    attResp = await startRegistration(options);
                } catch (error) {
                    if (error.name === 'InvalidStateError') {
                         showStatus('Error: Authenticator was probably already registered by user', 'error');
                    } else {
                        showStatus(error.message, 'error');
                    }
                    throw error;
                }

                // 3. Send response to server
                const verificationResp = await fetch('/api/register/verify', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, response: attResp })
                });

                const verificationJSON = await verificationResp.json();
                if (verificationJSON && verificationJSON.verified) {
                    showStatus('Registration successful!', 'success');
                } else {
                    showStatus('Registration failed: ' + JSON.stringify(verificationJSON), 'error');
                }
            } catch (e) {
                console.error(e);
                // Status already updated in some cases
            }
        });

        document.getElementById('loginBtn').addEventListener('click', async () => {
            const username = usernameInput.value;
            if (!username) return showStatus('Please enter a username', 'error');

            try {
                // 1. Get options from server
                const resp = await fetch('/api/login/options', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username })
                });
                const options = await resp.json();

                // 2. Pass options to browser authenticator
                const asseResp = await startAuthentication(options);

                // 3. Send response to server
                const verificationResp = await fetch('/api/login/verify', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, response: asseResp })
                });

                const verificationJSON = await verificationResp.json();
                if (verificationJSON && verificationJSON.verified) {
                    showStatus('Login successful!', 'success');
                } else {
                    showStatus('Login failed: ' + JSON.stringify(verificationJSON), 'error');
                }
            } catch (e) {
                console.error(e);
                showStatus(e.message, 'error');
            }
        });
    </script>
</body>
</html>
  `);
});

app.post('/api/register/options', async (c) => {
    const { username } = await c.req.json<{ username: string }>();
    const db = new Database(c.env.DB);

    let user = await db.getUser(username);
    if (!user) {
        const userId = crypto.randomUUID();
        await db.createUser(userId, username);
        user = { id: userId, username };
    }

    const userAuthenticators = await db.getUserAuthenticators(user.id);

    const options = await generateRegistrationOptions({
        rpName: c.env.RP_NAME,
        rpID: c.env.RP_ID,
        userID: user.id,
        userName: user.username,
        attestationType: 'none',
        excludeCredentials: userAuthenticators.map(authenticator => ({
            id: base64URLToUint8Array(authenticator.credentialID),
            type: 'public-key' as const,
            transports: authenticator.transports ? JSON.parse(authenticator.transports) : undefined,
        })),
        authenticatorSelection: {
            residentKey: 'preferred',
            userVerification: 'preferred',
            authenticatorAttachment: 'platform',
        },
    });

    await db.updateUserChallenge(user.id, options.challenge);

    return c.json(options);
});

app.post('/api/register/verify', async (c) => {
    const { username, response } = await c.req.json();
    const db = new Database(c.env.DB);
    const user = await db.getUser(username);

    if (!user || !user.current_challenge) {
        return c.json({ error: 'User or challenge not found' }, 400);
    }

    let verification;
    try {
        verification = await verifyRegistrationResponse({
            response,
            expectedChallenge: user.current_challenge,
            expectedOrigin: c.env.ORIGIN,
            expectedRPID: c.env.RP_ID,
        });
    } catch (error: unknown) {
        const errorMessage = error instanceof Error ? error.message : 'Unknown error';
        return c.json({ error: errorMessage }, 400);
    }

    if (verification.verified && verification.registrationInfo) {
        const { credentialPublicKey, credentialID, counter } = verification.registrationInfo;
        await db.saveAuthenticator({
            credentialID: uint8ArrayToBase64URL(credentialID),
            credentialPublicKey: uint8ArrayToBase64URL(credentialPublicKey),
            counter,
            transports: JSON.stringify(response.response.transports),
            user_id: user.id,
        });

        // Clear challenge
        await db.updateUserChallenge(user.id, '');
    }

    return c.json({ verified: verification.verified });
});

app.post('/api/login/options', async (c) => {
    const { username } = await c.req.json<{ username: string }>();
    const db = new Database(c.env.DB);
    const user = await db.getUser(username);

    if (!user) {
        return c.json({ error: 'User not found' }, 400);
    }

    const userAuthenticators = await db.getUserAuthenticators(user.id);

    const options = await generateAuthenticationOptions({
        rpID: c.env.RP_ID,
        allowCredentials: userAuthenticators.map(authenticator => ({
            id: base64URLToUint8Array(authenticator.credentialID),
            type: 'public-key' as const,
            transports: authenticator.transports ? JSON.parse(authenticator.transports) : undefined,
        })),
        userVerification: 'preferred',
    });

    await db.updateUserChallenge(user.id, options.challenge);

    return c.json(options);
});

app.post('/api/login/verify', async (c) => {
    const { username, response } = await c.req.json();
    const db = new Database(c.env.DB);
    const user = await db.getUser(username);

    if (!user || !user.current_challenge) {
        return c.json({ error: 'User or challenge not found' }, 400);
    }

    const authenticator = await db.getAuthenticator(response.id);
    if (!authenticator) {
        return c.json({ error: 'Authenticator not found' }, 400);
    }

    let verification;
    try {
        verification = await verifyAuthenticationResponse({
            response,
            expectedChallenge: user.current_challenge,
            expectedOrigin: c.env.ORIGIN,
            expectedRPID: c.env.RP_ID,
            authenticator: {
                credentialID: base64URLToUint8Array(authenticator.credentialID),
                credentialPublicKey: base64URLToUint8Array(authenticator.credentialPublicKey),
                counter: authenticator.counter,
                transports: authenticator.transports ? JSON.parse(authenticator.transports) : undefined,
            },
        });
    } catch (error: unknown) {
        const errorMessage = error instanceof Error ? error.message : 'Unknown error';
        return c.json({ error: errorMessage }, 400);
    }

    if (verification.verified) {
        await db.updateAuthenticatorCounter(authenticator.credentialID, verification.authenticationInfo.newCounter);
        await db.updateUserChallenge(user.id, '');
    }

    return c.json({ verified: verification.verified });
});

export default app;
