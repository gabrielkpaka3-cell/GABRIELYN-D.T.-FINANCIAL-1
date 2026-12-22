const mysql = require("mysql2/promise");
const bcrypt = require("bcryptjs");
const readline = require("readline");
require("dotenv").config();

const rl = readline.createInterface({
    input: process.stdin,
    output: process.stdout
});

function ask(question) {
    return new Promise(resolve => {
        rl.question(question, answer => {
            resolve(answer);
        });
    });
}

async function resetPasswords() {
    let connection;

    try {
        connection = await mysql.createConnection({
            host: process.env.DB_HOST,
            user: process.env.DB_USER,
            password: process.env.DB_PASSWORD,
            database: process.env.DB_NAME
        });

        const accounts = [
            { username: "gabrielboss", role: "BOSS" },
            { username: "accountant", role: "ACCOUNTANT" }
        ];

        console.log("\nGABRIELYN D.T. FINANCIAL SYSTEM");
        console.log("PASSWORD RESET");
        console.log("-------------------------------");

        for (const account of accounts) {
            const [users] = await connection.execute(
                `SELECT user_id FROM users
                 WHERE username = ?
                 AND role = ?
                 AND status = 'ACTIVE'`,
                [account.username, account.role]
            );

            if (users.length !== 1) {
                throw new Error("Account not found: " + account.username);
            }

            console.log("\nAccount:", account.username);

            const password = await ask("Enter new password: ");
            const confirmation = await ask("Confirm new password: ");

            if (password.length < 12) {
                throw new Error("Password must contain at least 12 characters.");
            }

            if (password !== confirmation) {
                throw new Error("Passwords do not match.");
            }

            const passwordHash = await bcrypt.hash(password, 12);

            await connection.execute(
                `UPDATE users
                 SET password_hash = ?
                 WHERE username = ? AND role = ?`,
                [passwordHash, account.username, account.role]
            );

            console.log("Password updated successfully.");
        }

        console.log("\nBOTH PASSWORDS RESET SUCCESSFULLY.");

    } catch (error) {
        console.error("\nERROR:", error.message);

    } finally {
        if (connection) {
            await connection.end();
        }

        rl.close();
    }
}

resetPasswords();