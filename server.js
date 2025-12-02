const express = require('express');
const jwt = require('jsonwebtoken');
const bcrypt = require('bcryptjs');
const { db, User, Project, Task } = require('./database/setup');
require('dotenv').config();

const app = express();
const PORT = process.env.PORT || 3000;

// Middleware
app.use(express.json());

// AUTH MIDDLEWARE
function requireAuth(req, res, next) {
    const authHeader = req.headers.authorization;

    if (!authHeader || !authHeader.startsWith("Bearer ")) {
        return res.status(401).json({ error: "Missing or invalid token" });
    }

    const token = authHeader.split(" ")[1];

    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        req.user = decoded; 
        next();
    } catch (error) {
        return res.status(401).json({ error: "Invalid token" });
    }
}

// ROLE-BASED AUTHORIZATION
function requireManager(req, res, next) {
    if (!req.user) {
        return res.status(401).json({ error: "Authentication required" });
    }
    if (req.user.role === "manager" || req.user.role === "admin") {
        return next();
    }
    return res.status(403).json({ error: "Forbidden: Manager or Admin only" });
}

function requireAdmin(req, res, next) {
    if (!req.user) {
        return res.status(401).json({ error: "Authentication required" });
    }
    if (req.user.role === "admin") {
        return next();
    }
    return res.status(403).json({ error: "Forbidden: Admin only" });
}

// Test DB
async function testConnection() {
    try {
        await db.authenticate();
        console.log('Database connection established.');
    } catch (error) {
        console.error('Unable to connect:', error);
    }
}
testConnection();

// AUTH ROUTES
app.post('/api/register', async (req, res) => {
    try {
        const { name, email, password, role = 'employee' } = req.body;

        const allowedRoles = ['employee', 'manager', 'admin'];
        if (!allowedRoles.includes(role)) {
            return res.status(400).json({ error: 'Invalid role' });
        }

        const existingUser = await User.findOne({ where: { email } });
        if (existingUser) {
            return res.status(400).json({ error: 'User already exists' });
        }

        const hashedPassword = await bcrypt.hash(password, 10);

        const newUser = await User.create({
            name,
            email,
            password: hashedPassword,
            role
        });

        const tokenPayload = {
            id: newUser.id,
            name: newUser.name,
            email: newUser.email,
            role: newUser.role
        };

        const token = jwt.sign(tokenPayload, process.env.JWT_SECRET, {
            expiresIn: "24h"
        });

        res.status(201).json({
            message: 'User registered successfully',
            token: token,
            user: tokenPayload
        });

    } catch (error) {
        console.error('Register error:', error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

app.post('/api/login', async (req, res) => {
    try {
        const { email, password } = req.body;

        const user = await User.findOne({ where: { email } });
        if (!user) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        const isValidPassword = await bcrypt.compare(password, user.password);
        if (!isValidPassword) {
            return res.status(401).json({ error: 'Invalid email or password' });
        }

        const tokenPayload = {
            id: user.id,
            name: user.name,
            email: user.email,
            role: user.role
        };

        const token = jwt.sign(tokenPayload, process.env.JWT_SECRET, {
            expiresIn: "24h"
        });

        res.json({
            message: "Login successful",
            token: token,
            user: tokenPayload
        });

    } catch (error) {
        console.error("Login error:", error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// LOGOUT
app.post('/api/logout', (req, res) => {
    return res.json({
        message: "Logout successful. JWT cannot be invalidated server-side."
    });
});

// USER ROUTES

// ✔ FIXED: GET /api/users/profile
app.get('/api/users/profile', requireAuth, async (req, res) => {
    try {
        const user = await User.findByPk(req.user.id, {
            attributes: ['id', 'name', 'email', 'role']
        });

        if (!user) {
            return res.status(404).json({ error: "User not found" });
        }

        res.json(user);
    } catch (error) {
        console.error("Profile error:", error);
        res.status(500).json({ error: "Failed to fetch profile" });
    }
});

// ✔ FIXED: GET /api/users (ADMIN ONLY)
app.get('/api/users', requireAuth, requireAdmin, async (req, res) => {
    try {
        const users = await User.findAll({
            attributes: ['id', 'name', 'email', 'role']
        });

        res.json(users);
    } catch (error) {
        console.error("Users error:", error);
        res.status(500).json({ error: "Failed to fetch users" });
    }
});

// PROJECT ROUTES

// GET all projects
app.get('/api/projects', requireAuth, async (req, res) => {
    try {
        const projects = await Project.findAll({
            include: [{
                model: User,
                as: 'manager',
                attributes: ['id', 'name', 'email']
            }]
        });

        res.json(projects);
    } catch (error) {
        console.error("Projects error:", error);
        res.status(500).json({ error: "Failed to fetch projects" });
    }
});

// GET single project
app.get('/api/projects/:id', requireAuth, async (req, res) => {
    try {
        const project = await Project.findByPk(req.params.id, {
            include: [
                {
                    model: User,
                    as: 'manager',
                    attributes: ['id', 'name', 'email']
                },
                {
                    model: Task,
                    include: [{
                        model: User,
                        as: 'assignedUser',
                        attributes: ['id', 'name', 'email']
                    }]
                }
            ]
        });

        if (!project) {
            return res.status(404).json({ error: 'Project not found' });
        }

        res.json(project);
    } catch (error) {
        console.error("Project error:", error);
        res.status(500).json({ error: "Failed to fetch project" });
    }
});

// POST create project — MANAGER+
app.post('/api/projects', requireAuth, requireManager, async (req, res) => {
    try {
        const { name, description, status = 'active' } = req.body;

        const newProject = await Project.create({
            name,
            description,
            status,
            managerId: req.user.id
        });

        res.status(201).json(newProject);
    } catch (error) {
        console.error('Create project error:', error);
        res.status(500).json({ error: 'Failed to create project' });
    }
});

// PUT update project — MANAGER+
app.put('/api/projects/:id', requireAuth, requireManager, async (req, res) => {
    try {
        const { name, description, status } = req.body;

        const [updated] = await Project.update(
            { name, description, status },
            { where: { id: req.params.id } }
        );

        if (!updated) {
            return res.status(404).json({ error: 'Project not found' });
        }

        const updatedProject = await Project.findByPk(req.params.id);
        res.json(updatedProject);
    } catch (error) {
        console.error('Update project error:', error);
        res.status(500).json({ error: 'Failed to update project' });
    }
});

// DELETE project — ADMIN ONLY
app.delete('/api/projects/:id', requireAuth, requireAdmin, async (req, res) => {
    try {
        const deleted = await Project.destroy({ where: { id: req.params.id } });

        if (!deleted) {
            return res.status(404).json({ error: 'Project not found' });
        }

        res.json({ message: 'Project deleted successfully' });
    } catch (error) {
        console.error('Delete project error:', error);
        res.status(500).json({ error: 'Failed to delete project' });
    }
});

// TASK ROUTES

app.get('/api/projects/:id/tasks', requireAuth, async (req, res) => {
    try {
        const tasks = await Task.findAll({
            where: { projectId: req.params.id },
            include: [{
                model: User,
                as: 'assignedUser',
                attributes: ['id', 'name', 'email']
            }]
        });

        res.json(tasks);
    } catch (error) {
        console.error("Tasks error:", error);
        res.status(500).json({ error: "Failed to fetch tasks" });
    }
});

app.post('/api/projects/:id/tasks', requireAuth, requireManager, async (req, res) => {
    try {
        const { title, description, assignedUserId, priority = 'medium' } = req.body;

        const newTask = await Task.create({
            title,
            description,
            projectId: req.params.id,
            assignedUserId,
            priority,
            status: 'pending'
        });

        res.status(201).json(newTask);
    } catch (error) {
        console.error("Create task error:", error);
        res.status(500).json({ error: "Failed to create task" });
    }
});

app.put('/api/tasks/:id', requireAuth, async (req, res) => {
    try {
        const { title, description, status, priority } = req.body;

        const [updated] = await Task.update(
            { title, description, status, priority },
            { where: { id: req.params.id } }
        );

        if (!updated) {
            return res.status(404).json({ error: "Task not found" });
        }

        const updatedTask = await Task.findByPk(req.params.id);
        res.json(updatedTask);
    } catch (error) {
        console.error("Update task error:", error);
        res.status(500).json({ error: "Failed to update task" });
    }
});

app.delete('/api/tasks/:id', requireAuth, requireManager, async (req, res) => {
    try {
        const deleted = await Task.destroy({ where: { id: req.params.id } });

        if (!deleted) {
            return res.status(404).json({ error: "Task not found" });
        }

        res.json({ message: "Task deleted successfully" });
    } catch (error) {
        console.error("Delete task error:", error);
        res.status(500).json({ error: "Failed to delete task" });
    }
});

// START SERVER
app.listen(PORT, () => {
    console.log(`Server running at http://localhost:${PORT}`);
});
