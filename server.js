// main server and logic for the application INSECURE BY DESIGN
const express = require('express');
const path = require('path');
const cookieParser = require('cookie-parser');
const db = require('./db');

const app = express();
const PORT = 3000;

//setup for the view engien
app.set('view engine', 'ejs');
app.set('views', path.join(__dirname, 'views'));

//middleware & parsing
app.use(express.urlencoded({ extended: true })); 
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// basic auth helper this is very insecure by design
function getCurrentUser(req, callback) {
  const username = req.cookies.username;
  if (!username) {
    return callback(null, null);
  }

  // non param query showing SQLite surface vunrebilites
  const query = `SELECT * FROM users WHERE username = '${username}'`;
  db.get(query, (err, user) => {
    if (err) return callback(err);
    callback(null, user || null);
  });
}

//insecure auth and descript error msgs 
function requireAuth(req, res, next) {
  getCurrentUser(req, (err, user) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!user) {
      return res.redirect('/login');
    }
    req.user = user;
    next();
  });
}

//ROUTES

// List posts (stored XSS vunrebilities)
app.get('/', (req, res) => {
  db.all('SELECT posts.*, users.username FROM posts LEFT JOIN users ON posts.user_id = users.id ORDER BY created_at DESC', (err, posts) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }

    getCurrentUser(req, (err2, user) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }
      res.render('index', { posts, user });
    });
  });
});

//view posts and comments
app.get('/post/:id', (req, res) => {
  const id = req.params.id;

  //id is baked in sql string
  const query = `
    SELECT posts.*, users.username
    FROM posts
    LEFT JOIN users ON posts.user_id = users.id
    WHERE posts.id = ${id}
  `;

  db.get(query, (err, post) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!post) {
      return res.status(404).send('Post not found');
    }

    //load the comments with direct string interpolation
    const commentsQuery = `
      SELECT comments.*, users.username
      FROM comments
      LEFT JOIN users ON comments.user_id = users.id
      WHERE comments.post_id = ${id}
      ORDER BY comments.created_at ASC
    `;

    db.all(commentsQuery, (err2, comments) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }

      getCurrentUser(req, (err3, user) => {
        if (err3) {
          return res.status(500).send(`DB error: ${err3.message}`);
        }
        //pass comments into to the view, note that comment content will be rendered unescaped
        res.render('post', { post, user, comments });
      });
    });
  });
});

//add a new comment, this version has no sanitisation, no CSRF, and weak ownership checks
app.post('/post/:id/comment', requireAuth, (req, res) => {
  const postId = req.params.id;
  const { content } = req.body;

  //again we just build the SQL string manually this is vulnerable to SQL injection
  const query = `
    INSERT INTO comments (post_id, user_id, content)
    VALUES (${postId}, ${req.user.id}, '${content}')
  `;

  db.run(query, function (err) {
    if (err) {
      //here we leak the full DB error
      return res.status(500).send(`DB error: ${err.message}`);
    }
    //redirect back to the thread so the new comment and any XSS is visible
    res.redirect(`/post/${postId}`);
  });
});

//delete a comment (once again priviledge is poor and any logged in user can delete any comment, and uses GET without CSRF)
app.get('/comment/:id/delete', requireAuth, (req, res) => {
  const commentId = req.params.id;

  const findQuery = `SELECT * FROM comments WHERE id = ${commentId}`;

  db.get(findQuery, (err, comment) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    if (!comment) {
      return res.status(404).send('Comment not found');
    }

    //this has no ownership check
    const deleteQuery = `DELETE FROM comments WHERE id = ${commentId}`;

    db.run(deleteQuery, function (err2) {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }
      res.redirect(`/post/${comment.post_id}`);
    });
  });
});

//delete post without auth or CSRF
app.get('/post/:id/delete', requireAuth, (req, res) => {
  const postId = req.params.id;

  //instead of checking req.user.id = post.user_id and use POST + CSRF we just skip all of that to show insecurities
  const deleteCommentsQuery = `DELETE FROM comments WHERE post_id = ${postId}`;
  const deletePostQuery = `DELETE FROM posts WHERE id = ${postId}`;

  db.run(deleteCommentsQuery, (err) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }

    db.run(deletePostQuery, (err2) => {
      if (err2) {
        return res.status(500).send(`DB error: ${err2.message}`);
      }
      res.redirect('/');
    });
  });
});

//registration stores plaintext
app.get('/register', (req, res) => {
  res.render('register', { error: null });
});

app.post('/register', (req, res) => {
  const { username, password } = req.body;

  //inserts have no no hashing or parameterisation
  const query = `
    INSERT INTO users (username, password)
    VALUES ('${username}', '${password}')
  `;

  db.run(query, function (err) {
    if (err) {
      return res.render('register', { error: `Error creating user: ${err.message}` });
    }
    res.redirect('/login');
  });
});

//login with SQL injection vulnerability
app.get('/login', (req, res) => {
  res.render('login', { error: null });
});

app.post('/login', (req, res) => {
  const { username, password } = req.body;

  // EXTREMELY INSECURE NEVER REUSE due to to SQL injection
  const query = `
    SELECT * FROM users
    WHERE username = '${username}' AND password = '${password}'
  `;

  db.get(query, (err, user) => {
    if (err) {
      return res.render('login', { error: `DB error: ${err.message}` });
    }
    if (!user) {
      return res.render('login', { error: 'Invalid credentials' });
    }

    // "sessions" are just a cookie and httponly is false
    res.cookie('username', user.username, { httpOnly: false }); 
    res.redirect('/');
  });
});

//logout is plain, theoretically could be made more vunreble to allow any user to logout any other user
app.get('/logout', (req, res) => {
  res.clearCookie('username');
  res.redirect('/');
});

//new post with stored XSS
app.get('/new', requireAuth, (req, res) => {
  res.render('new-post', { user: req.user, error: null });
});

app.post('/new', requireAuth, (req, res) => {
  const { title, content } = req.body;

  //no sanitisation and direct interpolation for insert
  const query = `
    INSERT INTO posts (user_id, title, content)
    VALUES (${req.user.id}, '${title}', '${content}')
  `;

  db.run(query, function (err) {
    if (err) {
      return res.render('new-post', { user: req.user, error: `DB error: ${err.message}` });
    }
    res.redirect('/');
  });
});

//search with reflected XSS
app.get('/search', (req, res) => {
  const q = req.query.q || '';

  if (!q) {
    return res.render('search', { q: '', results: [] });
  }

  //it also allows SQL injection, and q echoed unescaped in view
  const query = `
    SELECT posts.*, users.username FROM posts
    LEFT JOIN users ON posts.user_id = users.id
    WHERE title LIKE '%${q}%' OR content LIKE '%${q}%'
    ORDER BY created_at DESC
  `;

  db.all(query, (err, results) => {
    if (err) {
      return res.status(500).send(`DB error: ${err.message}`);
    }
    res.render('search', { q, results });
  });
});

//demo for DOM based XSS
app.get('/dom-xss', (req, res) => {
  res.render('dom-xss');
});

//start server on port 3000
app.listen(PORT, () => {
  console.log(`Insecure app running on http://localhost:${PORT}`);
});
