# Scanning behind a login

Use a test account that you can afford to change: a signed-in scan submits forms
as that user.

1. Under **Scanner > Scan**, enter the address to scan.
2. Under **Scanner > Sign-in**, pick how to sign in and press **Save and test**.
3. Back under **Scan**, leave **Sign in first** ticked and start the scan.

| Way to sign in | Use it for |
|---|---|
| **Login form** | An HTML form with a username and password. Hidden fields and anti-CSRF tokens are handled. |
| **Login API** | A JSON or form-encoded endpoint. Put `{{username}}` and `{{password}}` in the body. A token in the reply is sent as `Authorization: Bearer`; cookies work too. |
| **Session copied from my browser** | Single sign-on, one-time codes, or logins built with JavaScript. Paste the Cookie value or an Authorization header. The scan stops when this session ends, because it cannot be renewed. |

## How a dropped session is handled

Before the scan, Probelight requests a check page with and without the session
and looks for a difference: status or redirect, a sign-out link, a login form,
or the username. If there is none it does not start, since it could not notice a
dropped session. Set a **check page** that needs a login, or a text that appears
only when signed in.

The session is then verified after each group of crawled pages and after the
checks on each parameter. If it was dropped, Probelight signs in again and
repeats that work, because a session that ends between two probes can hide a
flaw or imitate one. Two refused sign-ins in a row stop the scan, so that the
account is not locked.

## What a signed-in scan skips

- Addresses and form values that sign out.
- Requests that carry a password field, or look like closing the account.
- The login request itself. To test the login form, run a scan without
  **Sign in first**.
- Requests seen to end the session, and anything on your own list.

Skipped requests are listed under the scan progress.

## Limits

- One account per scan; access differences between users are not compared.
- Anti-CSRF tokens that change on every request are not refreshed per probe.
- JavaScript is not run, so pages that exist only in the browser have to be
  captured through the proxy first.
