const express = require("express");
const jwt = require("jsonwebtoken");
const bcrypt = require("bcryptjs");

const app = express();
app.use(express.json());

const users = [
    {
        id: 1, email: "user@test.com", password: bcrypt.hashSync("user123", 8), role: "user"
    },
    { id: 2, email: "admin@test.com", password: bcrypt.hashSync("admin123", 8), role: "admin" }
]



function generateToken(user) {
    return jwt.sign(
        {
            id: user.id, email: user.email, role: user.role
        },
        "SECRETKEY",
        {
            expiresIn: "1h"
        }
    );
}

//middleware check authentication
function authMiddleware(req, res, next) {
    const token = req.headers["authorization"]?.split(" ")[1];

    if (!token) return res.status(401).json({ message: "NO token provided" });

    jwt.verify(token, "SECRETKEY", (err, decoded) => {
        if (err) return res.status(401).json({ message: "Invalid token" });

        req.user = decoded;
        next();
    });
}

//cheack admin

function adminMiddleware(req, res, next) {
    if (req.user.role != 'admin') {
        return res.status(403).json({ message: " Access ForBidden: Admin only" });
    }
    next();
}

//authentication app ko login kro

app.post("/auth/login", (req, res) => {
    const { email, password } = req.body;

    const user = users.find(u => u.email === email);
    if (!user) return res.status(404).json({ message: "User Not Found with email" });

    const validPass = bcrypt.compareSync(password, user.password);
    if (!validPass) return res.status(400).json({ message: "Invalid password" });

    const token = generateToken(user);
    res.json({ message: "Login Successfull", token });
});


//user authorization
app.get("/user/profile", authMiddleware, (req, res) => {
    res.json({
        message: "User Profile access granted",
        user: req.user
    });
});

//admin authorization

app.get("/admin/dashboard", authMiddleware, adminMiddleware, (req, res) => {
    res.json({
        message: " Amdin access granted",
        user: req.user
    });
});

app.listen(3000, () => {
    console.log("Server Running Successfully");
})