const bcrypt = require("bcryptjs");
const mysql = require("mysql2/promise");
require("dotenv").config();

async function testPasswords() {
    let connection;

    try {
        connection = await mysql.createConnection({
            host: process.env.DB_HOST,
            user: process.env.DB_USER,
            password: process.env.DB_PASSWORD,
            database: process.env.DB_NAME
        });

        console.log("\n================================");
        console.log("PASSWORD VERIFICATION TEST");
        console.log("================================");

        const [users] = await connection.execute(
            "SELECT username, role, status, password_hash FROM users"
        );

        if (users.length === 0) {
            console.log("No user accounts found.");
            return;
        }

        for (const user of users) {
            console.log("\nUsername:", user.username);
            console.log("Role:", user.role);
            console.log("Status:", user.status);

            const hash = user.password_hash;

            const validFormat =
                typeof hash === "string" &&
                /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/.test(hash);

            console.log("Valid bcrypt format:", validFormat);

            if (!validFormat) {
                console.log("Password hash is invalid.");
                continue;
            }

            const testResult = await bcrypt.compare(
                "temporary-test",
                hash
            );

            console.log(
                "Temporary test password matches:",
                testResult
            );
        }

        console.log("\n================================");
        console.log("TEST COMPLETED");
        console.log("================================");

    } catch (error) {
        console.error("Test error:", error.message);

    } finally {
        if (connection) {
            await connection.end();
        }
    }
}

testPasswords();