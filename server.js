// main server and logic for the application SECURE VERSION
// this version is a hardened mirror of the insecure app
const express = require('express');
const path = require('path');
const db = require('./db');

const helmet = require('helmet');
const session = require('express-session');
const csrf = require('csurf');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const morgan = require('morgan');

const app = express();
// run this on a different port than the insecure version so we can compare side by side
const PORT = 3001;

// setup for the view engine
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

// middleware & parsing & secure headers instead of defaults
app.use(helmet()); 
app.use(express.urlencoded({ extended: true }));
app.use(express.static(path.join(__dirname, 'public')));
app.use(morgan('dev')); // simple request logging

// session based auth instead of raw cookies
app.use(
  session({
    secret: 'change-this-in-a-real-app', // ok for assignment
    resave: false,
    saveUninitialized: false,
    cookie: {
      httpOnly: true, // stops js reading session cookie
      sameSite: 'lax'
      // this would be set in production over https only
      // secure: true 
    }
  })
);

// csrf protection must come after session + body parsing
app.use(csrf());

// expose the logged in user and csrf token to all views
app.use((req, res, next) => {
  res.locals.user = req.session.user || null;
  res.locals.csrfToken = req.csrfToken();
  next();
});

// simple login rate limit to slow down brute force attempts
const loginLimiter = rateLimit({
  windowMs: 60 * 1000, // 1 minute window
  max: 5,              // 5 attempts per minute per ip to stop brute force/dictionary
  handler: (req, res) => {
    // log when rate limiting kicks in
    logEvent(null, 'RATE_LIMIT', `Login rate limit hit from IP ${req.ip}`);
    return res
      .status(429)
      .send('Too many login attempts, please wait and try again.');
  }
});

// basic auth helper now uses server side session instead of cookies
function getCurrentUser(req, callback) {
  if (!req.session.user) {
    return callback(null, null);
  }
  // user object is stored in the session at login time
  callback(null, req.session.user);
}

// secure auth middleware, there is no db lookup here, just the session
function requireAuth(req, res, next) {
  if (!req.session.user) {
    return res.redirect('/login');
  }
  req.user = req.session.user;
  next();
}


// ROUTES

// list posts, this has the same functionality as insecure but safe sql and output is escaped in the views
app.get('/', (req, res) => {
  const query = `
    SELECT posts.*, users.username
    FROM posts
    LEFT JOIN users ON posts.user_id = users.id
    ORDER BY created_at DESC
  `;

  db.all(query, [], (err, posts) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }

    getCurrentUser(req, (err2, user) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }
      res.render('index', { posts, user, error: null });
    });
  });
});

// view posts and comments all ids are parameterised now
app.get('/post/:id', (req, res) => {
  const id = req.params.id;

  const postQuery = `
    SELECT posts.*, users.username
    FROM posts
    LEFT JOIN users ON posts.user_id = users.id
    WHERE posts.id = ?
  `;

  db.get(postQuery, [id], (err, post) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!post) {
      return res.status(404).send('Post not found');
    }

    const commentsQuery = `
      SELECT comments.*, users.username
      FROM comments
      LEFT JOIN users ON comments.user_id = users.id
      WHERE comments.post_id = ?
      ORDER BY comments.created_at ASC
    `;

    db.all(commentsQuery, [id], (err2, comments) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }

      getCurrentUser(req, (err3, user) => {
        if (err3) {
          return res.status(500).send(`DB error: ${err3.message}`);
        }
        // in the secure version the view uses escaped output to kill any stored xss
        res.render('post', { post, user, comments });
      });
    });
  });
});

// add new comment uses parameterised sql and is protected by csrf + auth now
app.post('/post/:id/comment', requireAuth, (req, res) => {
  const postId = req.params.id;
  const { content } = req.body;

  if (!content) {
    return res.redirect(`/post/${postId}`);
  }

  const query = `
    INSERT INTO comments (post_id, user_id, content)
    VALUES (?, ?, ?)
  `;

  db.run(query, [postId, req.user.id, content], function (err) {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    // log that a comment was added
    logEvent(req.user.id, 'ADD_COMMENT', `Post ID: ${postId}, Comment ID: ${this.lastID}`);
    res.redirect(`/post/${postId}`);
  });
});

// delete comment has it so that now only the owner can delete and we use POST instead of GET
app.post('/comment/:id/delete', requireAuth, (req, res) => {
  const commentId = req.params.id;

  const findQuery = `SELECT * FROM comments WHERE id = ?`;

  db.get(findQuery, [commentId], (err, comment) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!comment) {
      return res.status(404).send('Comment not found');
    }

    // secure version checks and enforces ownership before deleting
    if (comment.user_id !== req.user.id) {
      logEvent(req.user.id, 'UNAUTHORIZED_DELETE_COMMENT', `Comment ID: ${commentId}`);
      return res.status(403).send('You are not allowed to delete this comment.');
    }

    const deleteQuery = `DELETE FROM comments WHERE id = ?`;

    db.run(deleteQuery, [commentId], function (err2) {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }
      // log successful comment deletion
      logEvent(req.user.id, 'DELETE_COMMENT', `Comment ID: ${commentId}`);
      res.redirect(`/post/${comment.post_id}`);
    });
  });
});

// delete post the ownership check 
app.post('/post/:id/delete', requireAuth, (req, res) => {
  const postId = req.params.id;

  const findQuery = `SELECT * FROM posts WHERE id = ?`;

  db.get(findQuery, [postId], (err, post) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!post) {
      return res.status(404).send('Post not found');
    }

    // only the owner of the post can delete it here now
    if (post.user_id !== req.user.id) {
      logEvent(req.user.id, 'UNAUTHORIZED_DELETE_POST', `Post ID: ${postId}`);
      return res.status(403).send('You are not allowed to delete this post.');
    }

    const deleteCommentsQuery = `DELETE FROM comments WHERE post_id = ?`;
    const deletePostQuery = `DELETE FROM posts WHERE id = ?`;

    db.run(deleteCommentsQuery, [postId], (err2) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }

      db.run(deletePostQuery, [postId], (err3) => {
        if (err3) {
          return res.status(500).send(`DB error: ${err3.message}`);
        }
        // log successful post deletion
        logEvent(req.user.id, 'DELETE_POST', `Post ID: ${postId}`);
        res.redirect('/');
      });
    });
  });
});

// registration stores hashed passwords and uses param queries in this branch
app.get('/register', (req, res) => {
  res.render('register', { error: null });
});

app.post('/register', (req, res) => {
  const { username, password, confirmPassword } = req.body;

  if (!username || !password || !confirmPassword) {
    return res.render('register', { error: 'All fields are required.' });
  }
  if (password !== confirmPassword) {
    return res.render('register', { error: 'Passwords do not match.' });
  }
  if (password.length < 8) {
    return res.render('register', { error: 'Password must be at least 8 characters long.' });
  }

  // secure version salts and hashes passwords using bcrypt instead of plaintext storage
  bcrypt.hash(password, 10, (err, hash) => {
    if (err) {
      return res.status(500).send(`Hash error: ${err.message}`);
    }

    const query = `
      INSERT INTO users (username, password)
      VALUES (?, ?)
    `;

    db.run(query, [username, hash], function (dbErr) {
      if (dbErr) {
        if (dbErr.message.includes('UNIQUE')) {
          return res.render('register', { error: 'Username already taken.' });
        }
        return res.render('register', { error: `Error creating user: ${dbErr.message}` });
      }
      // log registration of new user
      logEvent(this.lastID, 'REGISTER', `New user: ${username}`);
      res.redirect('/login');
    });
  });
});

// login with parameterised query with bcrypt with rate limiting
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', loginLimiter, (req, res) => {
  const { username, password } = req.body;

  const query = `
    SELECT * FROM users
    WHERE username = ?
  `;

  db.get(query, [username], (err, user) => {
    if (err) {
      return res.render('login', { error: `DB error: ${err.message}` });
    }
    if (!user) {
      // log failed login for non-existing user
      logEvent(null, 'LOGIN_FAIL', `Username attempted: ${username}`);
      return res.render('login', { error: 'Invalid username or password.' });
    }

    // compare supplied password against the stored bcrypt hash
    bcrypt.compare(password, user.password, (cmpErr, ok) => {
      if (cmpErr) {
        return res.render('login', { error: `Hash error: ${cmpErr.message}` });
      }
      if (!ok) {
        // log failed login for wrong password
        logEvent(user.id, 'LOGIN_FAIL', `Password mismatch for username: ${username}`);
        return res.render('login', { error: 'Invalid username or password.' });
      }

      // in secure version we use a server side session instead of a raw cookie
      req.session.user = { id: user.id, username: user.username };
      // log successful login
      logEvent(user.id, 'LOGIN_SUCCESS', `Username: ${user.username}`);
      res.redirect('/');
    });
  });
});

// logout destroys the full server side session
app.get('/logout', (req, res) => {
  const userId = req.session.user ? req.session.user.id : null;
  if (userId) {
    logEvent(userId, 'LOGOUT', 'User logged out');
  }
  req.session.destroy(() => {
    res.redirect('/login');
  });
});

// new post has same feature as insecure but with parameterised insert and escaped output
app.get('/new', requireAuth, (req, res) => {
  res.render('new-post', { user: req.user, error: null });
});

app.post('/new', requireAuth, (req, res) => {
  const { title, content } = req.body;

  if (!title || !content) {
    return res.render('new-post', { user: req.user, error: 'Title and content are required.' });
  }

  const query = `
    INSERT INTO posts (user_id, title, content)
    VALUES (?, ?, ?)
  `;

  db.run(query, [req.user.id, title, content], function (err) {
    if (err) {
      return res.render('new-post', { user: req.user, error: `DB error: ${err.message}` });
    }
    // log post creation
    logEvent(req.user.id, 'CREATE_POST', `Post ID: ${this.lastID}`);
    res.redirect(`/post/${this.lastID}`);
  });
});

// search still has the  same behaviour but the query is now parameterised and result printing is escaped
app.get('/search', (req, res) => {
  const q = req.query.q || '';

  if (!q) {
    return res.render('search', { q: '', results: [] });
  }

  const query = `
    SELECT posts.*, users.username FROM posts
    LEFT JOIN users ON posts.user_id = users.id
    WHERE title LIKE ? OR content LIKE ?
    ORDER BY created_at DESC
  `;

  const like = `%${q}%`;

  db.all(query, [like, like], (err, results) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    res.render('search', { q, results });
  });
});

// demo for DOM based XSS, the secure version uses textContent in the client script instead of innerHTML
app.get('/dom-xss', (req, res) => {
  res.render('dom-xss');
});

// helper for logging for security events
function logEvent(userId, action, details = '') {
  const query = `
    INSERT INTO logs (user_id, action, details)
    VALUES (?, ?, ?)
  `;
  db.run(query, [userId, action, details]);
}

// start server on port 3001
app.listen(PORT, () => {
  console.log(`Secure app running on http://localhost:${PORT}`);
});
