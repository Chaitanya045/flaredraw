import { betterAuth } from 'better-auth'
import { APIError } from 'better-auth/api'
import type { Context } from 'hono'

// @security[auth-allowlist] Sign-in is restricted to the exact email addresses
// listed in the ALLOWED_EMAILS secret (comma-separated). Google's consent screen
// does NOT gate a non-Workspace OAuth client, so this check is the only gate.
// Fails closed: if ALLOWED_EMAILS is unset or empty, nobody can sign in.
export function isAuthEmailAllowed(
  email: string | null | undefined,
  allowedEmails: string | null | undefined,
): boolean {
  if (!email || !allowedEmails) return false
  const e = email.trim().toLowerCase()
  return allowedEmails
    .split(',')
    .map((a) => a.trim().toLowerCase())
    .filter(Boolean)
    .includes(e)
}

// Accept any context that has at least the auth-related bindings
// eslint-disable-next-line @typescript-eslint/no-explicit-any
export function createAuth(c: Context<any>) {
  const db = c.env.DB
  const allowed = c.env.ALLOWED_EMAILS as string | undefined
  return betterAuth({
    database: c.env.DB,
    secret: c.env.BETTER_AUTH_SECRET,
    baseURL: c.env.BETTER_AUTH_URL,
    emailAndPassword: {
      enabled: false,
    },
    socialProviders: {
      google: {
        clientId: c.env.GOOGLE_CLIENT_ID,
        clientSecret: c.env.GOOGLE_CLIENT_SECRET,
      },
    },
    // @security[auth-allowlist] Gate at account-create (new logins) AND
    // session-create (existing accounts re-logging in). Fail closed.
    databaseHooks: {
      user: {
        create: {
          before: async (user: { email: string }) => {
            if (!isAuthEmailAllowed(user.email, allowed)) {
              throw new APIError('FORBIDDEN', { message: 'Access denied. This account is not authorised.' })
            }
            return { data: user }
          },
        },
      },
      session: {
        create: {
          before: async (session: { userId: string }) => {
            const row = await db
              .prepare('SELECT email FROM user WHERE id = ?')
              .bind(session.userId)
              .first()
            if (!isAuthEmailAllowed(row?.email as string | undefined, allowed)) {
              throw new APIError('FORBIDDEN', { message: 'Access denied. This account is not authorised.' })
            }
            return { data: session }
          },
        },
      },
    },
    trustedOrigins: [
      c.env.BETTER_AUTH_URL,
      'http://localhost:5173',
      'http://localhost:5174',
    ],
  })
}
