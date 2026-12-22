"use strict";

const mysql = require("mysql2/promise");
require("dotenv").config();

const database = mysql.createPool({
    host: process.env.DB_HOST,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD,
    database: process.env.DB_NAME,

    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0,
    decimalNumbers: true,

    // MySQL authentication compatibility
    // Development workaround for caching_sha2_password
    allowPublicKeyRetrieval: true
});

async function connectDatabase() {
    try {
        const connection = await database.getConnection();

        console.log("MySQL Database Connected Successfully!");

        connection.release();

        return true;

    } catch (error) {
        console.error("Database Connection Failed:", error.message);

        return false;
    }
}

module.exports = {
    database,
    connectDatabase
};