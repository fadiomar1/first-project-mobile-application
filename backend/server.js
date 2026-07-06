const express = require("express");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const fs = require("fs");

const app = express();
app.use(cors());
app.use(express.json());

const JWT_SECRET = "my_secret_key";
const DATA_FILE = "./data.json";

function loadData() {
  if (!fs.existsSync(DATA_FILE)) {
    fs.writeFileSync(DATA_FILE, JSON.stringify({ users: [], tasks: [] }, null, 2));
  }
  return JSON.parse(fs.readFileSync(DATA_FILE));
}

function saveData(data) {
  fs.writeFileSync(DATA_FILE, JSON.stringify(data, null, 2));
}

app.get("/", (req, res) => {
  res.send("Backend is running");
});

app.post("/api/register", async (req, res) => {
  const { name, email, password } = req.body;
  const data = loadData();

  if (!name || !email || !password) {
    return res.status(400).json({ message: "All fields are required" });
  }

  const userExists = data.users.find((u) => u.email === email);
  if (userExists) {
    return res.status(400).json({ message: "Email already exists" });
  }

  const hashedPassword = await bcrypt.hash(password, 10);

  const user = {
    id: Date.now().toString(),
    name,
    email,
    password: hashedPassword,
  };

  data.users.push(user);
  saveData(data);

  res.json({ message: "Account created successfully" });
});

app.post("/api/login", async (req, res) => {
  const { email, password } = req.body;
  const data = loadData();

  const user = data.users.find((u) => u.email === email);
  if (!user) {
    return res.status(400).json({ message: "Invalid email or password" });
  }

  const isMatch = await bcrypt.compare(password, user.password);
  if (!isMatch) {
    return res.status(400).json({ message: "Invalid email or password" });
  }

  const token = jwt.sign({ userId: user.id }, JWT_SECRET);

  res.json({
    message: "Login successful",
    token,
    user: {
      id: user.id,
      name: user.name,
      email: user.email,
    },
  });
});

function auth(req, res, next) {
  const token = req.headers.authorization?.split(" ")[1];

  if (!token) {
    return res.status(401).json({ message: "No token provided" });
  }

  try {
    const decoded = jwt.verify(token, JWT_SECRET);
    req.userId = decoded.userId;
    next();
  } catch {
    res.status(401).json({ message: "Invalid token" });
  }
}

app.get("/api/tasks", auth, (req, res) => {
  const data = loadData();
  const tasks = data.tasks.filter((task) => task.userId === req.userId);
  res.json(tasks);
});

app.post("/api/tasks", auth, (req, res) => {
  const { title } = req.body;
  const data = loadData();

  if (!title) {
    return res.status(400).json({ message: "Task title is required" });
  }

  const task = {
    id: Date.now().toString(),
    userId: req.userId,
    title,
    done: false,
  };

  data.tasks.push(task);
  saveData(data);

  res.json(task);
});

app.put("/api/tasks/:id", auth, (req, res) => {
  const data = loadData();
  const task = data.tasks.find(
    (t) => t.id === req.params.id && t.userId === req.userId
  );

  if (!task) {
    return res.status(404).json({ message: "Task not found" });
  }

  task.title = req.body.title ?? task.title;
  task.done = req.body.done ?? task.done;

  saveData(data);
  res.json(task);
});

app.delete("/api/tasks/:id", auth, (req, res) => {
  const data = loadData();

  data.tasks = data.tasks.filter(
    (t) => !(t.id === req.params.id && t.userId === req.userId)
  );

  saveData(data);
  res.json({ message: "Task deleted" });
});

app.listen(5000, () => {
  console.log("Server running on http://localhost:5000");
});