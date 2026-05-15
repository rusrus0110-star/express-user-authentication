import express from "express";
import bcrypt from "bcrypt";
import "dotenv/config";

const app = express();

const PORT = process.env.PORT || 3333;
const SALT_ROUNDS = 10;

app.use(express.json());

const users = [];

function getRequiredEnvValue(name) {
  const value = process.env[name];

  if (!value) {
    throw new Error(`Missing required environment variable: ${name}`);
  }

  return value;
}

function getNextUserId() {
  if (users.length === 0) {
    return 1;
  }

  const maxId = Math.max(...users.map((user) => user.id));

  return maxId + 1;
}

function isValidEmail(email) {
  return (
    typeof email === "string" && email.includes("@") && email.includes(".")
  );
}

function normalizeEmail(email) {
  return email.trim().toLowerCase();
}

async function createTestUsers() {
  const adminEmail = normalizeEmail(getRequiredEnvValue("ADMIN_EMAIL"));
  const adminPassword = getRequiredEnvValue("ADMIN_PASSWORD");

  const testUserEmail = normalizeEmail(getRequiredEnvValue("TEST_USER_EMAIL"));
  const testUserPassword = getRequiredEnvValue("TEST_USER_PASSWORD");

  const forceChangeEmail = normalizeEmail(
    getRequiredEnvValue("FORCE_CHANGE_EMAIL"),
  );
  const forceChangePassword = getRequiredEnvValue("FORCE_CHANGE_PASSWORD");

  const hashedAdminPassword = await bcrypt.hash(adminPassword, SALT_ROUNDS);
  const hashedTestUserPassword = await bcrypt.hash(
    testUserPassword,
    SALT_ROUNDS,
  );
  const hashedForceChangePassword = await bcrypt.hash(
    forceChangePassword,
    SALT_ROUNDS,
  );

  users.push({
    id: getNextUserId(),
    email: adminEmail,
    password: hashedAdminPassword,
    role: "admin",
    mustChangePassword: false,
  });

  users.push({
    id: getNextUserId(),
    email: testUserEmail,
    password: hashedTestUserPassword,
    role: "user",
    mustChangePassword: false,
  });

  users.push({
    id: getNextUserId(),
    email: forceChangeEmail,
    password: hashedForceChangePassword,
    role: "user",
    mustChangePassword: true,
  });
}

function authMiddleware(req, res, next) {
  const emailFromHeader = req.headers["x-user-email"];

  if (!emailFromHeader) {
    return res.status(401).json({
      message: "Unauthorized. Header x-user-email is required.",
    });
  }

  const normalizedEmail = normalizeEmail(emailFromHeader);

  const user = users.find(
    (currentUser) => currentUser.email === normalizedEmail,
  );

  if (!user) {
    return res.status(401).json({
      message: "Unauthorized. User not found.",
    });
  }

  req.user = user;

  next();
}

function mustChangePasswordMiddleware(req, res, next) {
  if (req.user.mustChangePassword === true) {
    return res.status(403).json({
      message: "You must change your password before continuing.",
      redirectTo: "/change-password",
    });
  }

  next();
}

function adminMiddleware(req, res, next) {
  if (req.user.role !== "admin") {
    return res.status(403).json({
      message: "Access denied. Admin role is required.",
    });
  }

  next();
}

app.get("/", (req, res) => {
  res.status(200).json({
    message: "Server is working.",
  });
});

app.post("/register", async (req, res) => {
  try {
    const { email, password, role } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required.",
      });
    }

    if (!isValidEmail(email)) {
      return res.status(400).json({
        message: "Invalid email format.",
      });
    }

    if (password.length < 4) {
      return res.status(400).json({
        message: "Password must contain at least 4 characters.",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    const existingUser = users.find((user) => user.email === normalizedEmail);

    if (existingUser) {
      return res.status(409).json({
        message: "Email is already registered.",
      });
    }

    const hashedPassword = await bcrypt.hash(password, SALT_ROUNDS);

    const newUser = {
      id: getNextUserId(),
      email: normalizedEmail,
      password: hashedPassword,
      role: role === "admin" ? "admin" : "user",
      mustChangePassword: false,
    };

    users.push(newUser);

    res.status(201).json({
      message: "User registered successfully.",
      user: {
        id: newUser.id,
        email: newUser.email,
        role: newUser.role,
        mustChangePassword: newUser.mustChangePassword,
      },
    });
  } catch (error) {
    console.error("Register error:", error);

    res.status(500).json({
      message: "Error registering user.",
    });
  }
});

app.post("/login", async (req, res) => {
  try {
    const { email, password } = req.body;

    if (!email || !password) {
      return res.status(400).json({
        message: "Email and password are required.",
      });
    }

    const normalizedEmail = normalizeEmail(email);

    const user = users.find(
      (currentUser) => currentUser.email === normalizedEmail,
    );

    if (!user) {
      return res.status(400).json({
        message: "Invalid email or password.",
      });
    }

    const isPasswordValid = await bcrypt.compare(password, user.password);

    if (!isPasswordValid) {
      return res.status(400).json({
        message: "Invalid email or password.",
      });
    }

    if (user.mustChangePassword === true) {
      return res.status(403).json({
        message: "You must change your password.",
        redirectTo: "/change-password",
      });
    }

    res.status(200).json({
      message: "Login successful.",
      user: {
        id: user.id,
        email: user.email,
        role: user.role,
        mustChangePassword: user.mustChangePassword,
      },
    });
  } catch (error) {
    console.error("Login error:", error);

    res.status(500).json({
      message: "Error logging in.",
    });
  }
});

app.post("/change-password", authMiddleware, async (req, res) => {
  try {
    const { newPassword } = req.body;

    if (!newPassword) {
      return res.status(400).json({
        message: "New password is required.",
      });
    }

    if (newPassword.length < 4) {
      return res.status(400).json({
        message: "Password must contain at least 4 characters.",
      });
    }

    const hashedPassword = await bcrypt.hash(newPassword, SALT_ROUNDS);

    req.user.password = hashedPassword;
    req.user.mustChangePassword = false;

    res.status(200).json({
      message: "Password changed successfully.",
      user: {
        id: req.user.id,
        email: req.user.email,
        role: req.user.role,
        mustChangePassword: req.user.mustChangePassword,
      },
    });
  } catch (error) {
    console.error("Change password error:", error);

    res.status(500).json({
      message: "Error changing password.",
    });
  }
});

app.post(
  "/delete-account",
  authMiddleware,
  mustChangePasswordMiddleware,
  async (req, res) => {
    try {
      const { currentPassword } = req.body;

      if (!currentPassword) {
        return res.status(400).json({
          message: "Current password is required.",
        });
      }

      const isPasswordValid = await bcrypt.compare(
        currentPassword,
        req.user.password,
      );

      if (!isPasswordValid) {
        return res.status(400).json({
          message: "Invalid password.",
        });
      }

      const userIndex = users.findIndex((user) => user.id === req.user.id);

      if (userIndex === -1) {
        return res.status(404).json({
          message: "User not found.",
        });
      }

      users.splice(userIndex, 1);

      res.status(200).json({
        message: "Account deleted successfully.",
      });
    } catch (error) {
      console.error("Delete account error:", error);

      res.status(500).json({
        message: "Error deleting account.",
      });
    }
  },
);

app.get(
  "/admin",
  authMiddleware,
  mustChangePasswordMiddleware,
  adminMiddleware,
  (req, res) => {
    res.status(200).json({
      message: "Welcome to admin page.",
      user: {
        id: req.user.id,
        email: req.user.email,
        role: req.user.role,
      },
    });
  },
);

app.post(
  "/change-email",
  authMiddleware,
  mustChangePasswordMiddleware,
  async (req, res) => {
    try {
      const { newEmail, currentPassword } = req.body;

      if (!newEmail || !currentPassword) {
        return res.status(400).json({
          message: "New email and current password are required.",
        });
      }

      if (!isValidEmail(newEmail)) {
        return res.status(400).json({
          message: "Invalid email format.",
        });
      }

      const isPasswordValid = await bcrypt.compare(
        currentPassword,
        req.user.password,
      );

      if (!isPasswordValid) {
        return res.status(400).json({
          message: "Invalid password.",
        });
      }

      const normalizedNewEmail = normalizeEmail(newEmail);

      const existingUser = users.find(
        (user) => user.email === normalizedNewEmail,
      );

      if (existingUser) {
        return res.status(409).json({
          message: "Email is already registered.",
        });
      }

      req.user.email = normalizedNewEmail;

      res.status(200).json({
        message: "Email changed successfully.",
        user: {
          id: req.user.id,
          email: req.user.email,
          role: req.user.role,
          mustChangePassword: req.user.mustChangePassword,
        },
      });
    } catch (error) {
      console.error("Change email error:", error);

      res.status(500).json({
        message: "Error changing email.",
      });
    }
  },
);

app.get("/users", (req, res) => {
  const safeUsers = users.map((user) => ({
    id: user.id,
    email: user.email,
    role: user.role,
    mustChangePassword: user.mustChangePassword,
  }));

  res.status(200).json(safeUsers);
});

createTestUsers()
  .then(() => {
    app.listen(PORT, () => {
      console.log(`Server is running at http://127.0.0.1:${PORT}`);
    });
  })
  .catch((error) => {
    console.error("Failed to start server:", error.message);
    process.exit(1);
  });
