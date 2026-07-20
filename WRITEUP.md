# WRITEUP.md

I fixed the five intentional security issues in GreenThumb’s `server.js`. For each one below, I will explain what was vulnerable, what payload I used to test it, what I changed, and what the fix still does not protect against.

---

## FIX 1 — SQL injection in login

### What was vulnerable

The login code built the SQL query by putting `username` and `password` directly into the string:

```js
const sql =
  `SELECT id, username FROM users ` +
  `WHERE username = '${username}' AND password = '${password}'`;
```

That was a problem because attacker input was treated like SQL code instead of just text. Since the query was built with string concatenation, someone could inject SQL and bypass the password check.

### Payload I used

I tested this with the username:

```text
curator' -- 
```

and any password. The `--` comments out the rest of the query, so the password check gets skipped and the login goes through.

### Fix I applied

I changed the query to use placeholders:

```js
const sql =
  `SELECT id, username FROM users ` +
  `WHERE username = ? AND password = ?`;

user = get(sql, [username, password]);
```

This works because the database treats the input as data, not SQL syntax. The quotes and comment characters no longer change the query structure.

### Limit of the fix

This stops SQL injection in the login form, but it does not protect against stolen passwords, weak passwords, or a compromised database.

---

## FIX 2 — SQL injection in search

### What was vulnerable

The search route also used string concatenation in SQL:

```js
const sql =
  `SELECT id, title, species, location FROM listings ` +
  `WHERE title LIKE '%${q}%' OR species LIKE '%${q}%' ` +
  `ORDER BY ${sort}`;
```

That meant both the search term and the `sort` value could be used to inject SQL. The search term could break out of the `LIKE` clause, and the `sort` parameter could be used to alter the `ORDER BY` section.

### Payload I used

For the search box, I tried:

```text
' UNION SELECT 1, username, password, 'x' FROM users --
```

This made the query return user data instead of just listings. For the sort parameter, I tested values that were not meant to be accepted, which showed that the query was still being built from user input.

### Fix I applied

I fixed it in two parts:

- I changed the search term to use placeholders.
- I added an allow-list for sort values.

```js
const allowedSorts = {
  'created_at DESC': 'created_at DESC',
  'created_at ASC': 'created_at ASC',
  'title ASC': 'title ASC',
  'title DESC': 'title DESC',
  'species ASC': 'species ASC',
  'species DESC': 'species DESC',
  'location ASC': 'location ASC',
  'location DESC': 'location DESC',
};

const orderExpr = allowedSorts[sort] || 'created_at DESC';

const sql =
  `SELECT id, title, species, location FROM listings ` +
  `WHERE title LIKE ? OR species LIKE ? ` +
  `ORDER BY ${orderExpr}`;

const likeTerm = `%${q}%`;
rows = all(sql, [likeTerm, likeTerm]);
```

This works because the search text is now safely bound, and the sort option can only be one of the values I allowed.

### Limit of the fix

This blocks injection through search, but it does not protect the rest of the app if another route has the same kind of bug.

---

## FIX 3 — Reflected XSS in search

### What was vulnerable

The search page printed the raw search query back into the HTML:

```js
const heading = `<h1>Search</h1><p class="note">Showing results for “${q}”</p>`;
```

Since the query was not escaped, the browser could treat it like HTML. That makes reflected XSS possible.

### Payload I used

I tested with:

```html
<img src=x onerror=alert(1)>
```

When that was submitted as the search term, it got inserted into the page and executed.

### Fix I applied

I HTML-escaped the search term before putting it in the page:

```js
const heading = `<h1>Search</h1><p class="note">Showing results for “${escapeHtml(q)}”</p>`;
```

I also escaped the query error message and the listing fields shown in search results.

This works because the browser displays the input as text instead of parsing it as markup.

### Limit of the fix

This fixes reflected XSS in the search page, but it would not help if some other page later prints unescaped user input.

---

## FIX 4 — Stored XSS in comments

### What was vulnerable

The listing page rendered comments directly:

```js
<p class="comment-body">${c.body}</p>
```

The comment body was stored exactly as submitted, so if someone posted HTML or JavaScript, it would be saved in the database and run every time the page was loaded. Other listing fields like title and description were also printed without escaping.

### Payload I used

I posted this as a comment:

```html
<img src=x onerror=alert('stored xss')>
```

That payload stayed in the database and ran whenever someone opened the listing page.

### Fix I applied

I escaped the comment body and other user-influenced fields before rendering them:

```js
<p class="comment-body">${escapeHtml(c.body)}</p>
<p class="comment-meta">— ${escapeHtml(c.author)}, ${escapeHtml(c.created_at)}</p>
```

I also escaped the listing title, species, location, and description.

This works because the browser no longer sees attacker input as HTML.

### Limit of the fix

This protects the page from rendering dangerous stored HTML, but it does not remove bad data already in the database or fix other pages that might still output it unsafely.

---

## FIX 5 — Insecure session cookie and missing CSP

### What was vulnerable

The session cookie was originally set like this:

```js
res.setHeader('Set-Cookie', `sid=${token}; Path=/`);
```

That cookie had no `HttpOnly`, no `SameSite`, and no `Secure` flag. The app also did not send a Content Security Policy. That made it easier for XSS to steal sessions and for inline scripts to run.

### Payload I used

To test the impact, I used an XSS payload that tried to read `document.cookie`, such as:

```html
<img src=x onerror=alert(document.cookie)>
```

Without CSP, the script ran. Without `HttpOnly`, the session cookie was readable from JavaScript.

### Fix I applied

I added cookie protections:

```js
const cookieParts = [
  `sid=${token}`,
  'Path=/',
  'HttpOnly',
  'SameSite=Lax',
];

if (process.env.NODE_ENV === 'production') {
  cookieParts.push('Secure');
}

res.setHeader('Set-Cookie', cookieParts.join('; '));
```

I also added a CSP middleware near the top of the file:

```js
app.use((req, res, next) => {
  res.setHeader(
    'Content-Security-Policy',
    "default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
  );
  next();
});
```

This works because `HttpOnly` keeps JavaScript from reading the cookie, `SameSite` reduces cross-site request risk, `Secure` protects the cookie over HTTPS, and CSP blocks inline script execution.

### Limit of the fix

These protections reduce the damage from XSS and cookie theft, but they do not fix every possible browser-side attack or prevent future injection bugs elsewhere in the app.

---

## Final thoughts

The main lesson from this assignment is that user input should never be trusted in SQL or HTML. Using parameterized queries, escaping output, secure cookie flags, and CSP all help protect the app in different ways.