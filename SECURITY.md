# Security

artex-maze stands in front of a real application, so a bug in it matters.

Please report a vulnerability privately: on the repository's **Security** tab,
choose **Report a vulnerability**. Don't open a public issue for it. Only the
latest release gets fixes.

In scope, for example:

- a request that crashes or exhausts the proxy
- a way to make the maze attack someone else, or run script in a visitor's
  browser
- a visitor's data shown to another client
- a way for one person to get another flagged
- a way to tell the maze's secrets from real ones without its seed

Not a vulnerability: the leaked passwords, the SQL injection, the open admin
area and everything else under the honey prefixes. They are the maze. If you
run one and aren't sure, `artex-maze check` tells you.
