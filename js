// Import required modules
const express = require("express");
const jwt = require("jsonwebtoken");
const bodyParser = require("body-parser");

const app = express();
app.use(bodyParser.json());

// Secret key for JWT
const SECRET_KEY = "mysecretkey";

// Sample users with roles
const users = [
  { username: "admin", password: "12345", role: "Admin" },
  { username: "mod", password: "12345", role: "Moderator" },
  { username: "user", password: "12345", role: "User" },
];

// 🟢 Login Route — issues JWT with role
app.post("/login", (req, res) => {
  const { username, password } = req.body;
  const foundUser = users.find(
    (u) => u.username === username && u.password === password
  );

  if (!foundUser) return res.status(401).json({ message: "Invalid credentials" });

  // Include role in token payload
  const token = jwt.sign(
    { username: foundUser.username, role: foundUser.role },
    SECRET_KEY,
    { expiresIn: "1h" }
  );

  res.json({ message: "Login successful", token });
});

// 🛡 Middleware — verify JWT and extract role
function verifyToken(req, res, next) {
  const authHeader = req.headers["authorization"];
  const token = authHeader && authHeader.split(" ")[1];
  if (!token) return res.status(403).json({ message: "No token provided" });

  jwt.verify(token, SECRET_KEY, (err, decoded) => {
    if (err) return res.status(401).json({ message: "Invalid or expired token" });
    req.user = decoded; // contains username and role
    next();
  });
}

// 🧩 Role-based authorization middleware
function authorizeRoles(...allowedRoles) {
  return (req, res, next) => {
    if (!allowedRoles.includes(req.user.role)) {
      return res.status(403).json({ message: "Access denied: insufficient role" });
    }
    next();
  };
}

// 🔒 Protected routes for different roles
app.get("/admin/dashboard", verifyToken, authorizeRoles("Admin"), (req, res) => {
  res.json({ message: `Welcome Admin ${req.user.username}!` });
});

app.get("/moderator/manage", verifyToken, authorizeRoles("Moderator", "Admin"), (req, res) => {
  res.json({ message: `Hello ${req.user.role}, you can manage content.` });
});

app.get("/user/profile", verifyToken, authorizeRoles("User", "Moderator", "Admin"), (req, res) => {
  res.json({ message: `Welcome ${req.user.username}, this is your profile.` });
});

// Start the server
app.listen(5000, () => {
  console.log("Server running on http://localhost:5000");
});
