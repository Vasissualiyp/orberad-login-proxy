# Proxy sign-in: what it protects

## What a "kind of browser" is, and what confirming and revoking protect

The proxy names a person, not a device. So the plugin makes a hint from the user and the
browser's User-Agent without its digits, dots and underscores, and the base remembers and blocks
that hint: "this kind of browser of this user". An update of the browser or the system keeps it.

What it does:

- A kind of browser that was never confirmed for that user has to be confirmed once (with
  confirmation on, the default).
- Revoking a device blocks that kind of browser for that user from signing in by itself again, not
  your other browsers. Two machines with the same browser and system share a hint: revoking one
  blocks both, until `orberad web login unblock login-proxy <hint>`.

What it does **not** do: stop someone who has your account at the proxy. The User-Agent is
chosen by the browser, and every site you visit can read yours. Whoever signs in at the proxy as
you and copies the User-Agent of a browser you confirmed and did not revoke gets in without
being asked. With `confirm_new_machines = false` any other User-Agent gets in too, so revoking
then keeps out only that one kind of browser. The lock is the proxy's own sign-in: give it a
second factor, and when a device is lost or stolen **end its session at the proxy** (or remove
the user there) as well as here.

Revoking a device ends every session that this method made for the same user in the same kind of
browser, a second machine with that browser included. Sessions of your other browsers and of other
sign-in methods stay: after a theft, end those of the lost device too, or all others at once.

## A server reachable from the internet

This method counts as single sign-on, so it is enough on its own once a user is listed. While its
settings are missing or broken, the listed users count for nothing: such a server does not start
with this method alone, and your last other method cannot be removed. The same holds while no proxy
listener has the user header in `identity_headers`. Whether the proxy really sends it is not known
there: run `orberad login-proxy check` before every restart after a change, and try the sign-in. If
the server does not start, correct the settings or run `orberad web login add password --totp`, which
needs no running server; while it runs, `orberad web pair` is the way back.
