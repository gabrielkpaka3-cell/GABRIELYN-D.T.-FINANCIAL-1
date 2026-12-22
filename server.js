"use strict";

const express = require("express");
const session = require("express-session");
const helmet = require("helmet");
const path = require("path");
const bcrypt = require("bcryptjs");
require("dotenv").config();

const { database, connectDatabase } = require("./database");

const {
    generatePDF,
    generateExcel
} = require("./backend/reports/reportGenerator");

const app = express();
const PORT = process.env.PORT || 5000;

// ==========================================
// SECURITY AND MIDDLEWARE
// ==========================================

app.use(helmet({
    contentSecurityPolicy: false
}));

app.use(express.json());
app.use(express.urlencoded({ extended: true }));

if (!process.env.SESSION_SECRET) {
    throw new Error("SESSION_SECRET is missing from .env");
}

app.use(session({
    secret: process.env.SESSION_SECRET,
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        secure: false,
        sameSite: "lax",
        maxAge: 1000 * 60 * 60 * 8
    }
}));

app.use(express.static(path.join(__dirname, "public")));

// ==========================================
// AUTHENTICATION
// ==========================================

function requireLogin(req, res, next) {
    if (!req.session.user) {
        return res.status(401).json({
            success: false,
            message: "Please login first."
        });
    }

    next();
}

function requireBoss(req, res, next) {
    if (!req.session.user || req.session.user.role !== "BOSS") {
        return res.status(403).json({
            success: false,
            message: "Boss permission required."
        });
    }

    next();
}

function requireAccountant(req, res, next) {
    if (!req.session.user || req.session.user.role !== "ACCOUNTANT") {
        return res.status(403).json({
            success: false,
            message: "Accountant permission required."
        });
    }

    next();
}

// ==========================================
// VALIDATION HELPERS
// ==========================================

function validAmount(amount) {
    const value = Number(amount);

    return Number.isFinite(value) && value > 0;
}

function validCurrency(currency) {
    return ["USD", "LRD"].includes(currency);
}

function validText(value, maximum = 255) {
    return typeof value === "string" &&
        value.trim().length > 0 &&
        value.trim().length <= maximum;
}

function money(value) {
    return Number(Number(value || 0).toFixed(2));
}

function getUserId(req) {
    return req.session.user.user_id;
}

// ==========================================
// AUDIT LOG HELPER
// ==========================================

async function recordAuditLog(req, action, description) {
    try {
        const userId = req.session?.user?.user_id || null;
        const ipAddress = req.ip || null;

        await database.query(`
            INSERT INTO audit_logs (
                user_id,
                action,
                description,
                ip_address
            )
            VALUES (?, ?, ?, ?)
        `, [
            userId,
            action,
            description,
            ipAddress
        ]);

    } catch (error) {
        console.error("Audit log error:", error);
    }
}

// ==========================================
// SYSTEM INFORMATION
// ==========================================

async function initializeSystemInformation() {
    await database.query(
        "CREATE TABLE IF NOT EXISTS system_information (" +
        "id INT PRIMARY KEY, " +
        "system_name VARCHAR(255) NOT NULL, " +
        "system_version VARCHAR(50) NOT NULL, " +
        "system_description TEXT, " +
        "business_name VARCHAR(255) NOT NULL, " +
        "business_phone VARCHAR(100), " +
        "business_email VARCHAR(255), " +
        "business_address TEXT)"
    );

    await database.query(
        "INSERT IGNORE INTO system_information (" +
        "id, system_name, system_version, system_description, " +
        "business_name, business_phone, business_email, business_address" +
        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [
            1,
            "GABRIELYN D.T. FINANCIAL SYSTEM",
            "1.0.0",
            "Financial management system.",
            "Ma. Finda & Sons Printing Press",
            "",
            "",
            ""
        ]
    );
}

// ==========================================
// CURRENT USER
// ==========================================

app.get("/api/me", (req, res) => {
    if (!req.session.user) {
        return res.json({
            authenticated: false
        });
    }

    res.json({
        authenticated: true,
        user: req.session.user
    });
});

// ==========================================
// LOGIN
// ==========================================

app.post("/api/login", async (req, res) => {
    try {
        const { username, password } = req.body;

        if (!username || !password) {
            return res.status(400).json({
                success: false,
                message: "Username and password are required."
            });
        }

        const [users] = await database.query(
            `SELECT user_id, full_name, username, password_hash, role
             FROM users
             WHERE username = ?
             LIMIT 1`,
            [username.trim()]
        );

        if (users.length === 0) {
            return res.status(401).json({
                success: false,
                message: "Invalid username or password."
            });
        }

        const user = users[0];

        const passwordMatches = await bcrypt.compare(
            password,
            user.password_hash
        );

        if (!passwordMatches) {
            return res.status(401).json({
                success: false,
                message: "Invalid username or password."
            });
        }

        req.session.user = {
            user_id: user.user_id,
            full_name: user.full_name,
            username: user.username,
            role: user.role
        };

        await recordAuditLog(
    req,
    "LOGIN",
    `${user.full_name} (${user.role}) logged into the system.`
);

        res.json({
            success: true,
            message: "Login successful.",
            user: req.session.user
        });

    } catch (error) {
        console.error("Login error:", error);

        res.status(500).json({
            success: false,
            message: "Unable to login."
        });
    }
});

// ==========================================
// LOGOUT
// ==========================================

app.post("/api/logout", async (req, res) => {
    const user = req.session.user;

    if (user) {
        await recordAuditLog(
            req,
            "LOGOUT",
            `${user.full_name} (${user.role}) logged out of the system.`
        );
    }

    req.session.destroy(error => {
        if (error) {
            return res.status(500).json({
                success: false,
                message: "Unable to logout."
            });
        }

        res.clearCookie("connect.sid");

        res.json({
            success: true,
            message: "Logged out successfully."
        });
    });
});

// ==========================================
// SYSTEM SETTINGS
// ==========================================

app.get("/api/system-settings", requireLogin, async (req, res) => {
    try {
        const [rows] = await database.query(
            "SELECT * FROM system_information WHERE id = 1"
        );

        res.json({
            success: true,
            settings: rows[0]
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to load system settings."
        });
    }
});

app.put("/api/system-settings", requireBoss, async (req, res) => {
    try {
        const {
            system_name,
            system_version,
            system_description,
            business_name,
            business_phone,
            business_email,
            business_address
        } = req.body;

        if (
            !validText(system_name, 255) ||
            !validText(system_version, 50) ||
            typeof system_description !== "string" ||
            system_description.length > 5000 ||
            !validText(business_name, 255) ||
            typeof business_phone !== "string" ||
            typeof business_email !== "string" ||
            typeof business_address !== "string"
        ) {
            return res.status(400).json({
                success: false,
                message: "Please provide valid system information."
            });
        }

        await database.query(`
            UPDATE system_information
            SET
                system_name = ?,
                system_version = ?,
                system_description = ?,
                business_name = ?,
                business_phone = ?,
                business_email = ?,
                business_address = ?
            WHERE id = 1
        `, [
            system_name.trim(),
            system_version.trim(),
            system_description.trim(),
            business_name.trim(),
            business_phone.trim(),
            business_email.trim(),
            business_address.trim()
        ]);

        res.json({
            success: true,
            message: "System information updated successfully."
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to update system information."
        });
    }
});

// ==========================================
// OPENING BALANCES
// ==========================================

app.get("/api/accounts/opening-balances", requireLogin, async (req, res) => {
    try {
        const [accounts] = await database.query(`
            SELECT currency, opening_balance, current_balance,
                   opening_balance_set
            FROM currency_accounts
            ORDER BY currency
        `);

        res.json({
            success: true,
            accounts
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to load opening balances."
        });
    }
});

app.post("/api/accounts/opening-balances", requireBoss, async (req, res) => {
    const { USD, LRD } = req.body;

    if (
        USD === undefined ||
        LRD === undefined ||
        !Number.isFinite(Number(USD)) ||
        !Number.isFinite(Number(LRD)) ||
        Number(USD) < 0 ||
        Number(LRD) < 0
    ) {
        return res.status(400).json({
            success: false,
            message: "Enter valid opening balances."
        });
    }

    let connection;

    try {
        connection = await database.getConnection();

        await connection.beginTransaction();

        const [accounts] = await connection.query(`
            SELECT currency, opening_balance_set
            FROM currency_accounts
            FOR UPDATE
        `);

        if (accounts.length !== 2) {
            throw new Error("USD and LRD accounts must exist.");
        }

        if (accounts.some(account =>
            Number(account.opening_balance_set) === 1
        )) {
            await connection.rollback();

            return res.status(400).json({
                success: false,
                message: "Opening balances have already been set."
            });
        }

        await connection.query(`
            UPDATE currency_accounts
            SET opening_balance = ?,
                current_balance = ?,
                opening_balance_set = 1
            WHERE currency = 'USD'
        `, [money(USD), money(USD)]);

        await connection.query(`
            UPDATE currency_accounts
            SET opening_balance = ?,
                current_balance = ?,
                opening_balance_set = 1
            WHERE currency = 'LRD'
        `, [money(LRD), money(LRD)]);

        await connection.commit();

        res.json({
            success: true,
            message: "Opening balances saved successfully."
        });

    } catch (error) {
        if (connection) {
            await connection.rollback();
        }

        console.error("Opening balances error:", error);

        res.status(500).json({
            success: false,
            message: "Unable to save opening balances."
        });

    } finally {
        if (connection) {
            connection.release();
        }
    }
});

// ==========================================
// ACCOUNTANT: MONEY RECEIVED
// ==========================================

app.post(
    "/api/accountant/money-received",
    requireAccountant,
    async (req, res) => {
        try {
            const {
                amount,
                currency,
                customer_name,
                description,
                payment_method,
                reference_number
            } = req.body;

            if (!validAmount(amount) || !validCurrency(currency)) {
                return res.status(400).json({
                    success: false,
                    message: "Enter a valid amount and currency."
                });
            }

            if (!validText(description, 1000)) {
                return res.status(400).json({
                    success: false,
                    message: "Please provide a description."
                });
            }

            const [result] = await database.query(`
                INSERT INTO transactions (
                    transaction_type,
                    amount,
                    currency,
                    customer_name,
                    description,
                    payment_method,
                    reference_number,
                    recorded_by,
                    transaction_date,
                    approval_status
                )
                VALUES (
                    'INCOME', ?, ?, ?, ?, ?, ?, ?, NOW(), 'PENDING'
                )
            `, [
                money(amount),
                currency,
                customer_name || null,
                description.trim(),
                payment_method || null,
                reference_number || null,
                getUserId(req)
            ]);

            await recordAuditLog(
    req,
    "MONEY_RECEIVED_SUBMITTED",
    `Submitted ${currency} ${money(amount)}. Description: ${description.trim()}`
);

            res.json({
                success: true,
                message: "Money received submitted for Boss approval.",
                transaction_id: result.insertId,
                approval_status: "PENDING"
            });

        } catch (error) {
            console.error("Money received error:", error);

            res.status(500).json({
                success: false,
                message: "Unable to record money received."
            });
        }
    }
);

// ==========================================
// ACCOUNTANT: MONEY USED
// ==========================================

app.post("/api/accountant/money-used", requireAccountant, async (req, res) => {
    try {
        const {
            amount,
            currency,
            purpose,
            recipient_name
        } = req.body;

        if (!validAmount(amount) || !validCurrency(currency)) {
            return res.status(400).json({
                success: false,
                message: "Enter a valid amount and currency."
            });
        }

        if (!validText(purpose, 1000)) {
            return res.status(400).json({
                success: false,
                message: "Please provide the purpose."
            });
        }

        const [result] = await database.query(`
            INSERT INTO money_requests (
                requested_by,
                amount,
                currency,
                purpose,
                recipient_name,
                status,
                requested_at
            )
            VALUES (?, ?, ?, ?, ?, 'PENDING', NOW())
        `, [
            getUserId(req),
            money(amount),
            currency,
            purpose.trim(),
            recipient_name || null
        ]);

        // RECORD AUDIT LOG
        await recordAuditLog(
            req,
            "MONEY_USED_SUBMITTED",
            `Submitted a money request of ${currency} ${money(amount)}. Purpose: ${purpose.trim()}`
        );

        res.json({
            success: true,
            message: "Money request submitted successfully.",
            request_id: result.insertId
        });

    } catch (error) {
        console.error("Money used error:", error);

        res.status(500).json({
            success: false,
            message: "Unable to submit money request."
        });
    }
});

// ==========================================
// ACCOUNTANT: VIEW OWN RECORDS
// ==========================================

app.get("/api/accountant/records", requireAccountant, async (req, res) => {
    try {
        const [received] = await database.query(`
    SELECT *
    FROM transactions
    WHERE recorded_by = ?
      AND transaction_type = 'INCOME'
      AND deleted_at IS NULL
    ORDER BY transaction_date DESC
`, [getUserId(req)]);

const [used] = await database.query(`
    SELECT *
    FROM money_requests
    WHERE requested_by = ?
      AND deleted_at IS NULL
    ORDER BY requested_at DESC
`, [getUserId(req)]);

        res.json({
            success: true,
            received,
            used
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to load your records."
        });
    }
});

// ==========================================
// BOSS: VIEW APPROVALS
// ==========================================

app.get("/api/boss/approvals", requireBoss, async (req, res) => {
    try {
        const [income] = await database.query(`
            SELECT
                t.*,
                u.full_name AS recorded_by_name
            FROM transactions t
            LEFT JOIN users u ON t.recorded_by = u.user_id
            WHERE t.transaction_type = 'INCOME'
              AND t.approval_status = 'PENDING'
              AND (t.is_reversed = 0 OR t.is_reversed IS NULL)
            ORDER BY t.transaction_date DESC
        `);

        const [expenses] = await database.query(`
            SELECT
                r.*,
                u.full_name AS requested_by_name
            FROM money_requests r
            LEFT JOIN users u ON r.requested_by = u.user_id
            WHERE r.status = 'PENDING'
            ORDER BY r.requested_at DESC
        `);

        res.json({
            success: true,
            income,
            expenses
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to load approvals."
        });
    }
});

// ==========================================
// BOSS: APPROVE OR REJECT INCOME
// ==========================================

app.post("/api/boss/income/:id/review", requireBoss, async (req, res) => {
    const connection = await database.getConnection();

    try {
        const transactionId = Number(req.params.id);
        const { decision, review_note } = req.body;

        if (
            !Number.isSafeInteger(transactionId) ||
            transactionId <= 0 ||
            !["APPROVED", "REJECTED"].includes(decision)
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid review request."
            });
        }

        await connection.beginTransaction();

        const [rows] = await connection.query(`
            SELECT *
            FROM transactions
            WHERE transaction_id = ?
              AND transaction_type = 'INCOME'
            FOR UPDATE
        `, [transactionId]);

        if (rows.length === 0) {
            await connection.rollback();

            return res.status(404).json({
                success: false,
                message: "Income record not found."
            });
        }

        const transaction = rows[0];

        if (transaction.approval_status !== "PENDING") {
            await connection.rollback();

            return res.status(400).json({
                success: false,
                message: "This record has already been reviewed."
            });
        }

        await connection.query(`
            UPDATE transactions
            SET approval_status = ?,
                reviewed_by = ?,
                review_note = ?,
                reviewed_at = NOW()
            WHERE transaction_id = ?
        `, [
            decision,
            getUserId(req),
            typeof review_note === "string" ? review_note.trim() : null,
            transactionId
        ]);

        if (decision === "APPROVED") {
            const [balanceResult] = await connection.query(`
                UPDATE currency_accounts
                SET current_balance = current_balance + ?
                WHERE currency = ?
            `, [transaction.amount, transaction.currency]);

            if (balanceResult.affectedRows !== 1) {
                throw new Error("Currency account was not found.");
            }
        }

        await connection.commit();

        res.json({
            success: true,
            message: `Income record ${decision.toLowerCase()} successfully.`
        });

    } catch (error) {
        await connection.rollback();
        console.error("Income review error:", error);

        res.status(500).json({
            success: false,
            message: "Unable to review income record."
        });

    } finally {
        connection.release();
    }
});

// ==========================================
// BOSS: APPROVE OR REJECT EXPENSE
// ==========================================

app.post("/api/boss/expenses/:id/review", requireBoss, async (req, res) => {
    const connection = await database.getConnection();
    let transactionStarted = false;

    try {
        const requestId = Number(req.params.id);
        const { decision, review_note } = req.body;

        if (
            !Number.isSafeInteger(requestId) ||
            requestId <= 0 ||
            !["APPROVED", "REJECTED"].includes(decision)
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid review request."
            });
        }

        await connection.beginTransaction();
        transactionStarted = true;

        const [rows] = await connection.query(`
            SELECT *
            FROM money_requests
            WHERE request_id = ?
              AND deleted_at IS NULL
            FOR UPDATE
        `, [requestId]);

        if (rows.length === 0) {
            await connection.rollback();
            transactionStarted = false;

            return res.status(404).json({
                success: false,
                message: "Money request not found."
            });
        }

        const request = rows[0];

        if (request.status !== "PENDING") {
            await connection.rollback();
            transactionStarted = false;

            return res.status(400).json({
                success: false,
                message: "This request has already been reviewed."
            });
        }

        if (decision === "APPROVED") {
            const [accounts] = await connection.query(`
                SELECT current_balance
                FROM currency_accounts
                WHERE currency = ?
                FOR UPDATE
            `, [request.currency]);

            if (
                accounts.length === 0 ||
                Number(accounts[0].current_balance) < Number(request.amount)
            ) {
                await connection.rollback();
                transactionStarted = false;

                return res.status(400).json({
                    success: false,
                    message: "Insufficient balance."
                });
            }

            await connection.query(`
                UPDATE currency_accounts
                SET current_balance = current_balance - ?
                WHERE currency = ?
            `, [request.amount, request.currency]);

            // Create approved expense linked to original request
            await connection.query(`
                INSERT INTO transactions (
                    transaction_type,
                    amount,
                    currency,
                    customer_name,
                    description,
                    request_id,
                    recorded_by,
                    transaction_date,
                    approval_status
                )
                VALUES (
                    'APPROVED_EXPENSE',
                    ?, ?, ?, ?, ?, ?, NOW(), 'APPROVED'
                )
            `, [
                request.amount,
                request.currency,
                request.recipient_name || null,
                request.purpose,
                requestId,
                request.requested_by
            ]);
        }

        await connection.query(`
            UPDATE money_requests
            SET
                status = ?,
                reviewed_by = ?,
                review_note = ?,
                reviewed_at = NOW()
            WHERE request_id = ?
        `, [
            decision,
            getUserId(req),
            typeof review_note === "string"
                ? review_note.trim()
                : null,
            requestId
        ]);

        await connection.commit();
        transactionStarted = false;

        await recordAuditLog(
            req,
            "EXPENSE_REVIEW",
            `Money request #${requestId} was ${decision.toLowerCase()}.`
        );

        return res.json({
            success: true,
            message: `Money request ${decision.toLowerCase()} successfully.`
        });

    } catch (error) {
        if (transactionStarted) {
            await connection.rollback();
        }

        console.error("Expense review error:", error);

        return res.status(500).json({
            success: false,
            message: "Unable to review money request."
        });

    } finally {
        connection.release();
    }
});

// ==========================================
// BOSS: DELETE FINANCIAL RECORD
// SOFT DELETE WITH BALANCE PROTECTION
// ==========================================

app.post("/api/boss/delete-record", requireBoss, async (req, res) => {
    let connection;
    let transactionStarted = false;

    try {
        const { type, id } = req.body;

        if (!["transaction", "request"].includes(type) || !Number.isInteger(Number(id)) || Number(id) <= 0) {
            return res.status(400).json({
                success: false,
                message: "Invalid record type or ID."
            });
        }

        connection = await database.getConnection();

        await connection.beginTransaction();
        transactionStarted = true;

        const bossId = getUserId(req);
        let description = "";

        if (type === "transaction") {
            const [rows] = await connection.query(
                `SELECT *
                 FROM transactions
                 WHERE transaction_id = ?
                 AND deleted_at IS NULL
                 FOR UPDATE`,
                [id]
            );

            if (rows.length === 0) {
                throw new Error("Transaction not found or already deleted.");
            }

            const record = rows[0];

            if (record.is_reversed) {
                throw new Error("This transaction has already been reversed.");
            }

            if (record.approval_status === "APPROVED") {
                if (record.transaction_type === "INCOME") {
                    const [accounts] = await connection.query(
                        `SELECT current_balance
                         FROM currency_accounts
                         WHERE currency = ?
                         FOR UPDATE`,
                        [record.currency]
                    );

                    if (accounts.length === 0 ||
                        Number(accounts[0].current_balance) < Number(record.amount)) {
                        throw new Error(
                            "This income cannot be reversed because the current balance is insufficient."
                        );
                    }

                    await connection.query(
                        `UPDATE currency_accounts
                         SET current_balance = current_balance - ?
                         WHERE currency = ?`,
                        [record.amount, record.currency]
                    );

                } else if (record.transaction_type === "APPROVED_EXPENSE") {
                    await connection.query(
                        `UPDATE currency_accounts
                         SET current_balance = current_balance + ?
                         WHERE currency = ?`,
                        [record.amount, record.currency]
                    );

                } else {
                    throw new Error(
                        "This transaction type cannot be deleted through this feature."
                    );
                }

                await connection.query(
                    `UPDATE transactions
                     SET is_reversed = 1,
                         reversed_by = ?,
                         reversed_at = NOW(),
                         reversal_reason = 'Deleted by Boss'
                     WHERE transaction_id = ?`,
                    [bossId, id]
                );
            }

            await connection.query(
                `UPDATE transactions
                 SET deleted_at = NOW(),
                     deleted_by = ?
                 WHERE transaction_id = ?`,
                [bossId, id]
            );

            if (record.request_id) {
                await connection.query(
                    `UPDATE money_requests
                     SET deleted_at = NOW(),
                         deleted_by = ?
                     WHERE request_id = ?
                     AND deleted_at IS NULL`,
                    [bossId, record.request_id]
                );
            }

            description = `Boss deleted transaction #${id}. Type: ${record.transaction_type}, Amount: ${record.amount} ${record.currency}.`;

        } else {
            const [requests] = await connection.query(
                `SELECT *
                 FROM money_requests
                 WHERE request_id = ?
                 AND deleted_at IS NULL
                 FOR UPDATE`,
                [id]
            );

            if (requests.length === 0) {
                throw new Error("Money request not found or already deleted.");
            }

            const request = requests[0];

            if (request.status === "APPROVED") {
                const [expenseRows] = await connection.query(
                    `SELECT *
                     FROM transactions
                     WHERE request_id = ?
                     AND transaction_type = 'APPROVED_EXPENSE'
                     AND deleted_at IS NULL
                     FOR UPDATE`,
                    [id]
                );

                if (expenseRows.length === 0) {
                    throw new Error(
                        "This approved request has no linked expense transaction. It cannot be safely deleted automatically."
                    );
                }

                const expense = expenseRows[0];

                if (!expense.is_reversed) {
                    await connection.query(
                        `UPDATE currency_accounts
                         SET current_balance = current_balance + ?
                         WHERE currency = ?`,
                        [expense.amount, expense.currency]
                    );

                    await connection.query(
                        `UPDATE transactions
                         SET is_reversed = 1,
                             reversed_by = ?,
                             reversed_at = NOW(),
                             reversal_reason = 'Approved request deleted by Boss',
                             deleted_at = NOW(),
                             deleted_by = ?
                         WHERE transaction_id = ?`,
                        [bossId, bossId, expense.transaction_id]
                    );
                } else {
                    await connection.query(
                        `UPDATE transactions
                         SET deleted_at = NOW(),
                             deleted_by = ?
                         WHERE transaction_id = ?`,
                        [bossId, expense.transaction_id]
                    );
                }
            }

            await connection.query(
                `UPDATE money_requests
                 SET deleted_at = NOW(),
                     deleted_by = ?
                 WHERE request_id = ?`,
                [bossId, id]
            );

            description = `Boss deleted money request #${id}. Amount: ${request.amount} ${request.currency}. Status: ${request.status}.`;
        }

        await connection.commit();
        transactionStarted = false;

        await recordAuditLog(req, "DELETE_FINANCIAL_RECORD", description);

        return res.json({
            success: true,
            message: "Record deleted successfully."
        });

    } catch (error) {
        if (connection && transactionStarted) {
            await connection.rollback();
        }

        console.error("Delete Record Error:", error);

        return res.status(400).json({
            success: false,
            message: error.message || "Unable to delete record."
        });

    } finally {
        if (connection) {
            connection.release();
        }
    }
});

// ==========================================
// BOSS: ALL TRANSACTIONS
// ==========================================

app.get("/api/boss/transactions", requireBoss, async (req, res) => {
    try {
        // Load transactions that have not been deleted or reversed
        const [transactions] = await database.query(`
            SELECT
                t.*,
                u.full_name AS recorded_by_name
            FROM transactions t
            LEFT JOIN users u ON t.recorded_by = u.user_id
            WHERE (t.is_reversed = 0 OR t.is_reversed IS NULL)
            AND t.deleted_at IS NULL
            ORDER BY t.transaction_date DESC
        `);

        // Load money requests that have not been deleted
        const [requests] = await database.query(`
            SELECT
                r.*,
                u.full_name AS requested_by_name
            FROM money_requests r
            LEFT JOIN users u ON r.requested_by = u.user_id
            WHERE r.deleted_at IS NULL
            ORDER BY r.requested_at DESC
        `);

        res.json({
            success: true,
            transactions,
            requests
        });

    } catch (error) {
        console.error("Boss transactions error:", error);

        res.status(500).json({
            success: false,
            message: "Unable to load transactions."
        });
    }
});

// ==========================================
// BOSS: REVERSE BALANCE AND SOFT-DELETE HELPER
// ==========================================

async function reverseDeletedTransaction(connection, transaction, bossId) {
    if (
        transaction.approval_status !== "APPROVED" ||
        Number(transaction.is_reversed) === 1
    ) {
        return;
    }

    const amount = transaction.amount;
    const currency = transaction.currency;

    // Approved expenses are added back.
    if (transaction.transaction_type === "APPROVED_EXPENSE") {
        await connection.execute(
            `UPDATE currency_accounts
             SET current_balance = current_balance + ?
             WHERE currency = ?`,
            [amount, currency]
        );
    }

    // Approved income and deposits are deducted.
    else if (
        transaction.transaction_type === "INCOME" ||
        transaction.transaction_type === "DEPOSIT"
    ) {
        const [result] = await connection.execute(
            `UPDATE currency_accounts
             SET current_balance = current_balance - ?
             WHERE currency = ?
             AND current_balance >= ?`,
            [amount, currency, amount]
        );

        if (result.affectedRows !== 1) {
            throw new Error(
                "This income cannot be deleted because some of its funds may already have been spent."
            );
        }
    }

    await connection.execute(
        `UPDATE transactions
         SET is_reversed = 1,
             reversed_by = ?,
             reversed_at = NOW(),
             reversal_reason = ?
         WHERE transaction_id = ?`,
        [
            bossId,
            "Balance reversed because Boss deleted this record.",
            transaction.transaction_id
        ]
    );
}


// ==========================================
// BOSS: DELETE TRANSACTION
// ==========================================

app.delete(
    "/api/boss/transactions/:id",
    requireBoss,
    async (req, res) => {
        let connection;
        let transactionStarted = false;

        try {
            const transactionId = Number(req.params.id);
            const bossId = getUserId(req);

            if (!Number.isInteger(transactionId) || transactionId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid transaction ID."
                });
            }

            connection = await database.getConnection();

            await connection.beginTransaction();
            transactionStarted = true;

            const [rows] = await connection.execute(
                `SELECT *
                 FROM transactions
                 WHERE transaction_id = ?
                 AND deleted_at IS NULL
                 FOR UPDATE`,
                [transactionId]
            );

            if (rows.length === 0) {
                throw new Error("Transaction not found or already deleted.");
            }

            const transaction = rows[0];

            // Reverse the financial effect before hiding the record.
            await reverseDeletedTransaction(
                connection,
                transaction,
                bossId
            );

            // Soft-delete the transaction.
            await connection.execute(
                `UPDATE transactions
                 SET deleted_at = NOW(),
                     deleted_by = ?
                 WHERE transaction_id = ?`,
                [bossId, transactionId]
            );

            // Also hide its original money request, if linked.
            if (transaction.request_id) {
                await connection.execute(
                    `UPDATE money_requests
                     SET deleted_at = NOW(),
                         deleted_by = ?
                     WHERE request_id = ?
                     AND deleted_at IS NULL`,
                    [bossId, transaction.request_id]
                );
            }

            // Record the deletion in the audit log.
            await connection.execute(
                `INSERT INTO audit_logs
                 (user_id, action, description, ip_address)
                 VALUES (?, ?, ?, ?)`,
                [
                    bossId,
                    "DELETE_TRANSACTION",
                    `Boss deleted transaction ID ${transactionId}. Type: ${transaction.transaction_type}, Amount: ${transaction.amount} ${transaction.currency}.`,
                    req.ip
                ]
            );

            await connection.commit();
            transactionStarted = false;

            res.json({
                success: true,
                message: "Transaction deleted successfully."
            });

        } catch (error) {
            if (connection && transactionStarted) {
                await connection.rollback();
            }

            res.status(400).json({
                success: false,
                message: error.message || "Unable to delete transaction."
            });

        } finally {
            if (connection) {
                connection.release();
            }
        }
    }
);


// ==========================================
// BOSS: DELETE MONEY REQUEST
// ==========================================

app.delete(
    "/api/boss/money-requests/:id",
    requireBoss,
    async (req, res) => {
        let connection;
        let transactionStarted = false;

        try {
            const requestId = Number(req.params.id);
            const bossId = getUserId(req);

            if (!Number.isInteger(requestId) || requestId <= 0) {
                return res.status(400).json({
                    success: false,
                    message: "Invalid money request ID."
                });
            }

            connection = await database.getConnection();

            await connection.beginTransaction();
            transactionStarted = true;

            const [requests] = await connection.execute(
                `SELECT *
                 FROM money_requests
                 WHERE request_id = ?
                 AND deleted_at IS NULL
                 FOR UPDATE`,
                [requestId]
            );

            if (requests.length === 0) {
                throw new Error("Money request not found or already deleted.");
            }

            const request = requests[0];

            // Approved requests must have a linked transaction.
            if (request.status === "APPROVED") {
                const [transactions] = await connection.execute(
                    `SELECT *
                     FROM transactions
                     WHERE request_id = ?
                     FOR UPDATE`,
                    [requestId]
                );

                if (transactions.length === 0) {
                    throw new Error(
                        "This approved request has no linked transaction. It cannot be safely deleted yet."
                    );
                }

                const expenseTransaction = transactions[0];

                if (
                    expenseTransaction.transaction_type !== "APPROVED_EXPENSE"
                ) {
                    throw new Error(
                        "The linked transaction is not an approved expense."
                    );
                }

                await reverseDeletedTransaction(
                    connection,
                    expenseTransaction,
                    bossId
                );

                await connection.execute(
                    `UPDATE transactions
                     SET deleted_at = NOW(),
                         deleted_by = ?
                     WHERE transaction_id = ?`,
                    [bossId, expenseTransaction.transaction_id]
                );
            }

            // Soft-delete the money request.
            await connection.execute(
                `UPDATE money_requests
                 SET deleted_at = NOW(),
                     deleted_by = ?
                 WHERE request_id = ?`,
                [bossId, requestId]
            );

            await connection.execute(
                `INSERT INTO audit_logs
                 (user_id, action, description, ip_address)
                 VALUES (?, ?, ?, ?)`,
                [
                    bossId,
                    "DELETE_MONEY_REQUEST",
                    `Boss deleted money request ID ${requestId}. Amount: ${request.amount} ${request.currency}. Status: ${request.status}.`,
                    req.ip
                ]
            );

            await connection.commit();
            transactionStarted = false;

            res.json({
                success: true,
                message: "Money request deleted successfully."
            });

        } catch (error) {
            if (connection && transactionStarted) {
                await connection.rollback();
            }

            res.status(400).json({
                success: false,
                message: error.message || "Unable to delete money request."
            });

        } finally {
            if (connection) {
                connection.release();
            }
        }
    }
);

// ==========================================
// DASHBOARD SUMMARY
// ==========================================

app.get("/api/dashboard/summary", requireLogin, async (req, res) => {
    try {
        const [accounts] = await database.query(`
            SELECT currency, opening_balance, current_balance
            FROM currency_accounts
            ORDER BY currency
        `);

        const [pending] = await database.query(`
            SELECT COUNT(*) AS total
            FROM money_requests
            WHERE status = 'PENDING'
        `);

        let pendingIncome = 0;

        if (req.session.user.role === "BOSS") {
            const [income] = await database.query(`
                SELECT COUNT(*) AS total
                FROM transactions
                WHERE transaction_type = 'INCOME'
                  AND approval_status = 'PENDING'
                  AND (is_reversed = 0 OR is_reversed IS NULL)
            `);

            pendingIncome = Number(income[0].total);
        }

        res.json({
            success: true,
            accounts,
            pending_requests: Number(pending[0].total) + pendingIncome
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to load dashboard summary."
        });
    }
});

// ==========================================
// BOSS: FINANCIAL REPORTS
// ==========================================

app.get("/api/boss/reports", requireBoss, async (req, res) => {
    try {
        const { startDate, endDate } = req.query;

        if (!startDate || !endDate) {
            return res.status(400).json({
                success: false,
                message: "Select a reporting period."
            });
        }

        if (
            !/^\d{4}-\d{2}-\d{2}$/.test(startDate) ||
            !/^\d{4}-\d{2}-\d{2}$/.test(endDate) ||
            startDate > endDate
        ) {
            return res.status(400).json({
                success: false,
                message: "Invalid reporting dates."
            });
        }

        const [reports] = await database.query(`
            SELECT
                currency,
                transaction_type,
                SUM(amount) AS total_amount,
                COUNT(*) AS transaction_count
            FROM transactions
            WHERE DATE(transaction_date) BETWEEN ? AND ?
              AND approval_status = 'APPROVED'
              AND (is_reversed = 0 OR is_reversed IS NULL)
            GROUP BY currency, transaction_type
            ORDER BY currency, transaction_type
        `, [startDate, endDate]);

        res.json({
            success: true,
            startDate,
            endDate,
            reports
        });

    } catch (error) {
        console.error(error);

        res.status(500).json({
            success: false,
            message: "Unable to generate financial report."
        });
    }
});

// ==========================================
// BOSS: PDF REPORT DOWNLOAD
// ==========================================

app.get("/api/boss/reports/pdf", requireBoss, async (req, res) => {
    try {
        const { startDate, endDate } = req.query;

        if (
            !startDate ||
            !endDate ||
            !/^\d{4}-\d{2}-\d{2}$/.test(startDate) ||
            !/^\d{4}-\d{2}-\d{2}$/.test(endDate) ||
            startDate > endDate
        ) {
            return res.status(400).json({
                success: false,
                message: "Please select valid reporting dates."
            });
        }

        // GET CURRENT USD AND LRD ACCOUNT BALANCES
        const [accounts] = await database.query(`
            SELECT
                currency,
                opening_balance,
                current_balance
            FROM currency_accounts
            WHERE currency IN ('USD', 'LRD')
            ORDER BY currency
        `);

        // GET APPROVED TRANSACTIONS FOR SELECTED PERIOD
        const [reports] = await database.query(`
            SELECT
                currency,
                transaction_type,
                SUM(amount) AS total_amount,
                COUNT(*) AS transaction_count
            FROM transactions
            WHERE DATE(transaction_date) BETWEEN ? AND ?
              AND approval_status = 'APPROVED'
              AND (is_reversed = 0 OR is_reversed IS NULL)
            GROUP BY currency, transaction_type
            ORDER BY currency, transaction_type
        `, [startDate, endDate]);

        // GENERATE PDF WITH ACCOUNT BALANCES
        await generatePDF(
            res,
            reports,
            accounts,
            startDate,
            endDate
        );

    } catch (error) {
        console.error("PDF report error:", error);

        if (!res.headersSent) {
            res.status(500).json({
                success: false,
                message: "Unable to generate PDF report."
            });
        }
    }
});


// ==========================================
// BOSS: EXCEL REPORT DOWNLOAD
// ==========================================

app.get("/api/boss/reports/excel", requireBoss, async (req, res) => {
    try {
        const { startDate, endDate } = req.query;

        if (
            !startDate ||
            !endDate ||
            !/^\d{4}-\d{2}-\d{2}$/.test(startDate) ||
            !/^\d{4}-\d{2}-\d{2}$/.test(endDate) ||
            startDate > endDate
        ) {
            return res.status(400).json({
                success: false,
                message: "Please select valid reporting dates."
            });
        }

        // GET CURRENT USD AND LRD ACCOUNT BALANCES
        const [accounts] = await database.query(`
            SELECT
                currency,
                opening_balance,
                current_balance
            FROM currency_accounts
            WHERE currency IN ('USD', 'LRD')
            ORDER BY currency
        `);

        // GET APPROVED TRANSACTIONS FOR SELECTED PERIOD
        const [reports] = await database.query(`
            SELECT
                currency,
                transaction_type,
                SUM(amount) AS total_amount,
                COUNT(*) AS transaction_count
            FROM transactions
            WHERE DATE(transaction_date) BETWEEN ? AND ?
              AND approval_status = 'APPROVED'
              AND (is_reversed = 0 OR is_reversed IS NULL)
            GROUP BY currency, transaction_type
            ORDER BY currency, transaction_type
        `, [startDate, endDate]);

        // GENERATE EXCEL WITH ACCOUNT BALANCES
        await generateExcel(
            res,
            reports,
            accounts,
            startDate,
            endDate
        );

    } catch (error) {
        console.error("Excel report error:", error);

        if (!res.headersSent) {
            res.status(500).json({
                success: false,
                message: "Unable to generate Excel report."
            });
        }
    }
});

// ==========================================
// BOSS: EXCEL REPORT DOWNLOAD
// ==========================================

app.get("/api/boss/reports/excel", requireBoss, async (req, res) => {
    try {
        const { startDate, endDate } = req.query;

        if (
            !startDate ||
            !endDate ||
            !/^\d{4}-\d{2}-\d{2}$/.test(startDate) ||
            !/^\d{4}-\d{2}-\d{2}$/.test(endDate) ||
            startDate > endDate
        ) {
            return res.status(400).json({
                success: false,
                message: "Please select valid reporting dates."
            });
        }

        const [reports] = await database.query(`
            SELECT
                currency,
                transaction_type,
                SUM(amount) AS total_amount,
                COUNT(*) AS transaction_count
            FROM transactions
            WHERE DATE(transaction_date) BETWEEN ? AND ?
              AND approval_status = 'APPROVED'
              AND (is_reversed = 0 OR is_reversed IS NULL)
            GROUP BY currency, transaction_type
            ORDER BY currency, transaction_type
        `, [startDate, endDate]);

        await generateExcel(res, reports, startDate, endDate);

    } catch (error) {
        console.error("Excel report error:", error);

        if (!res.headersSent) {
            res.status(500).json({
                success: false,
                message: "Unable to generate Excel report."
            });
        }
    }
});

// ==========================================
// SERVER START
// ==========================================

async function startServer() {
    try {
        const connected = await connectDatabase();

        if (!connected) {
            throw new Error("Unable to connect to MySQL.");
        }

        await initializeSystemInformation();

        app.listen(PORT, () => {
            console.log("--------------------------------------");
            console.log("GABRIELYN D.T. FINANCIAL SYSTEM");
            console.log(`Server running at http://localhost:${PORT}`);
            console.log("Frontend: Connected");
            console.log("Database: Connected");
            console.log("Authentication: Ready");
            console.log("--------------------------------------");
        });

    } catch (error) {
        console.error("Server startup failed:", error);
        process.exit(1);
    }
}

startServer();