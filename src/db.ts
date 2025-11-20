import { D1Database } from '@cloudflare/workers-types';

export interface User {
    id: string;
    username: string;
    current_challenge?: string;
}

export interface Authenticator {
    credentialID: string;
    credentialPublicKey: string;
    counter: number;
    transports?: string;
    user_id: string;
}

export class Database {
    constructor(private db: D1Database) { }

    async getUser(username: string): Promise<User | null> {
        return await this.db.prepare('SELECT * FROM users WHERE username = ?').bind(username).first<User>();
    }

    async getUserById(id: string): Promise<User | null> {
        return await this.db.prepare('SELECT * FROM users WHERE id = ?').bind(id).first<User>();
    }

    async createUser(id: string, username: string): Promise<void> {
        await this.db.prepare('INSERT INTO users (id, username) VALUES (?, ?)').bind(id, username).run();
    }

    async updateUserChallenge(userId: string, challenge: string): Promise<void> {
        await this.db.prepare('UPDATE users SET current_challenge = ? WHERE id = ?').bind(challenge, userId).run();
    }

    async getUserAuthenticators(userId: string): Promise<Authenticator[]> {
        const result = await this.db.prepare('SELECT * FROM authenticators WHERE user_id = ?').bind(userId).all<Authenticator>();
        return result.results;
    }

    async saveAuthenticator(authenticator: Authenticator): Promise<void> {
        await this.db.prepare(
            'INSERT INTO authenticators (credentialID, credentialPublicKey, counter, transports, user_id) VALUES (?, ?, ?, ?, ?)'
        ).bind(
            authenticator.credentialID,
            authenticator.credentialPublicKey,
            authenticator.counter,
            authenticator.transports,
            authenticator.user_id
        ).run();
    }

    async getAuthenticator(credentialID: string): Promise<Authenticator | null> {
        return await this.db.prepare('SELECT * FROM authenticators WHERE credentialID = ?').bind(credentialID).first<Authenticator>();
    }

    async updateAuthenticatorCounter(credentialID: string, counter: number): Promise<void> {
        await this.db.prepare('UPDATE authenticators SET counter = ? WHERE credentialID = ?').bind(counter, credentialID).run();
    }
}
