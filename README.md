# Express User Authentication

This project is a simple Express.js server that implements basic user authentication logic.

The project uses an in-memory array as a temporary database and `bcrypt` for password hashing.

## Environment Variables

This project uses environment variables for test user credentials and server configuration.

Create a `.env` file in the project root:

```env
PORT=3333

ADMIN_EMAIL=admin@test.com
ADMIN_PASSWORD=admin123

TEST_USER_EMAIL=user@test.com
TEST_USER_PASSWORD=user123

FORCE_CHANGE_EMAIL=change@test.com
FORCE_CHANGE_PASSWORD=old123

## Features

- Register a new user
- Check email uniqueness during registration
- Hash passwords with bcrypt
- Login user
- Force password change with `mustChangePassword`
- Change password
- Delete account after password confirmation
- Role-based access control
- Admin-only route
- Change email after password confirmation
- View users without exposing hashed passwords

## Tech Stack

- Node.js
- Express.js
- bcrypt

## Homework Tasks

| Task | Route                   | Description                                               |
| ---- | ----------------------- | --------------------------------------------------------- |
| 1    | `POST /register`        | Register a user with unique email validation              |
| 2    | `POST /change-password` | Change password and disable forced password change        |
| 3    | `POST /delete-account`  | Delete user account after confirming the current password |
| 4    | `GET /admin`            | Protect admin route with role-based access control        |
| 5    | `POST /change-email`    | Change user email after password confirmation             |
```
