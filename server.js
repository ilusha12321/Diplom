const WebSocket = require('ws');
const bcrypt = require('bcrypt');
const sqlite3 = require('sqlite3').verbose();

// Ініціалізація WebSocket-сервера на порту 3000
const server = new WebSocket.Server({ port: 3000 });

// Зберігання активних користувачів і їхніх WebSocket-з’єднань
const users = new Set();
const clients = new Map();
const loginAttempts = new Map();

// Ініціалізація бази даних SQLite
const db = new sqlite3.Database('users.db', (err) => {
    if (err) {
        console.error('Помилка підключення до бази даних:', err);
        return;
    }
    console.log('Підключено до бази даних SQLite');
    db.run(`CREATE TABLE IF NOT EXISTS users (
        username TEXT PRIMARY KEY,
        password TEXT NOT NULL,
        last_failed_attempt INTEGER DEFAULT 0,
        attempt_count INTEGER DEFAULT 0
    )`);
    db.run(`CREATE TABLE IF NOT EXISTS messages (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        from_username TEXT NOT NULL,
        to_username TEXT NOT NULL,
        audio TEXT,
        text TEXT,
        timestamp INTEGER NOT NULL,
        edited INTEGER DEFAULT 0,
        deleted INTEGER DEFAULT 0,
        is_steganography INTEGER DEFAULT 0, -- Додано поле
        FOREIGN KEY(from_username) REFERENCES users(username),
        FOREIGN KEY(to_username) REFERENCES users(username)
    )`);
    // Додавання is_steganography до існуючих баз, якщо поле ще не існує
    db.run(`ALTER TABLE messages ADD COLUMN is_steganography INTEGER DEFAULT 0`, (err) => {
        if (err && !err.message.includes('duplicate column name')) {
            console.error('Помилка додавання стовпця is_steganography:', err);
        }
    });
});

// Обробка нового WebSocket-з’єднання
server.on('connection', (ws) => {
    ws.on('message', async (message) => {
        try {
            const data = JSON.parse(message);

            if (data.type === 'register' || data.type === 'login') {
                const { username, password } = data;
                const now = Date.now();
                let userAttempts = loginAttempts.get(username) || { count: 0, lastAttempt: 0 };
                if (userAttempts.count >= 3 && now - userAttempts.lastAttempt < 5 * 60 * 1000) {
                    ws.send(JSON.stringify({ type: 'error', message: 'Забагато невдалих спроб. Спробуйте знову через 5 хвилин.' }));
                    ws.close();
                    return;
                }

                db.get('SELECT * FROM users WHERE username = ?', [username], async (err, row) => {
                    if (err) {
                        console.error('Помилка бази даних:', err);
                        ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                        return;
                    }

                    if (data.type === 'register') {
                        if (row) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Користувач уже існує' }));
                            return;
                        }
                        const hashedPassword = await bcrypt.hash(password, 10);
                        db.run('INSERT INTO users (username, password) VALUES (?, ?)', [username, hashedPassword], (err) => {
                            if (err) {
                                ws.send(JSON.stringify({ type: 'error', message: 'Помилка реєстрації' }));
                                return;
                            }
                            ws.send(JSON.stringify({ type: 'success', message: 'Реєстрація успішна. Увійдіть, щоб продовжити.' }));
                            broadcastUsers();
                        });
                    } else if (data.type === 'login') {
                        if (!row) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Користувач не знайдений' }));
                            updateLoginAttempts(username, userAttempts, now);
                            return;
                        }
                        const isValid = await bcrypt.compare(password, row.password);
                        if (!isValid) {
                            updateLoginAttempts(username, userAttempts, now);
                            ws.send(JSON.stringify({ type: 'error', message: 'Невірний пароль' }));
                            ws.close();
                            return;
                        }
                        if (users.has(username)) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Користувач уже підключений' }));
                            ws.close();
                            return;
                        }
                        loginAttempts.delete(username);
                        db.run('UPDATE users SET attempt_count = 0, last_failed_attempt = 0 WHERE username = ?', [username]);
                        users.add(username);
                        clients.set(ws, username);
                        ws.send(JSON.stringify({ type: 'success', message: 'Авторизація успішна' }));

                        db.all('SELECT username FROM users', [], (err, rows) => {
                            if (err) {
                                console.error('Помилка отримання контактів:', err);
                                return;
                            }
                            const allUsers = rows.map(row => row.username);
                            ws.send(JSON.stringify({ type: 'users', users: allUsers }));
                        });
                    }
                });
            } else if (data.type === 'message') {
                const now = Date.now();
                console.log('Отримано повідомлення:', data); // Логування для дебагу
                db.run(
                    'INSERT INTO messages (from_username, to_username, audio, text, timestamp, is_steganography) VALUES (?, ?, ?, ?, ?, ?)',
                    [data.from, data.to, data.audio || null, data.text || null, now, data.is_steganography || 0],
                    function (err) {
                        if (err) {
                            console.error('Помилка збереження повідомлення:', err);
                            ws.send(JSON.stringify({ type: 'error', message: 'Помилка збереження повідомлення' }));
                            return;
                        }
                        const messageData = {
                            type: 'message',
                            id: this.lastID,
                            from: data.from,
                            to: data.to,
                            audio: data.audio || null,
                            text: data.text || null,
                            timestamp: now,
                            is_steganography: data.is_steganography || 0
                        };
                        server.clients.forEach(client => {
                            if (client.readyState === WebSocket.OPEN && clients.get(client) === data.from) {
                                client.send(JSON.stringify(messageData));
                            }
                        });
                        server.clients.forEach(client => {
                            if (client.readyState === WebSocket.OPEN && clients.get(client) === data.to) {
                                client.send(JSON.stringify(messageData));
                            }
                        });
                    }
                );
            } else if (data.type === 'history') {
                const page = parseInt(data.page) || 1;
                const limit = parseInt(data.limit || 20);
                const offset = (page - 1) * limit;

                db.get(
                    `SELECT COUNT(*) AS total 
                    FROM messages 
                    WHERE deleted = 0 AND (
                        (from_username = ? AND to_username = ?) OR 
                        (from_username = ? AND to_username = ?)
                    )`,
                    [data.username, data.contact, data.contact, data.username],
                    (err, countRow) => {
                        if (err) {
                            console.error('Помилка підрахунку повідомлень:', err);
                            ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                            return;
                        }
                        const totalMessages = countRow.total;

                        db.all(
                            `SELECT id, from_username AS sender, to_username AS receiver, audio, text, timestamp, edited, is_steganography 
                            FROM messages 
                            WHERE deleted = 0 AND (
                                (from_username = ? AND to_username = ?) OR 
                                (from_username = ? AND to_username = ?)
                            ) 
                            ORDER BY timestamp ASC 
                            LIMIT ? OFFSET ?`,
                            [data.username, data.contact, data.contact, data.username, limit, offset],
                            (err, rows) => {
                                if (err) {
                                    console.error('Помилка отримання історії:', err);
                                    ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                                    return;
                                }
                                ws.send(JSON.stringify({
                                    type: 'history',
                                    messages: rows,
                                    totalMessages,
                                    page,
                                    limit
                                }));
                            }
                        );
                    }
                );
            } else if (data.type === 'edit_message') {
                const { username, messageId, text, to } = data;
                db.get(
                    'SELECT from_username FROM messages WHERE id = ? AND deleted = 0',
                    [messageId],
                    (err, row) => {
                        if (err) {
                            console.error('Помилка перевірки повідомлення:', err);
                            ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                            return;
                        }
                        if (!row) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Повідомлення не знайдено або видалено' }));
                            return;
                        }
                        if (row.from_username !== username) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Ви не можете редагувати це повідомлення' }));
                            return;
                        }
                        db.run(
                            'UPDATE messages SET text = ?, edited = 1 WHERE id = ?',
                            [text, messageId],
                            (err) => {
                                if (err) {
                                    console.error('Помилка редагування повідомлення:', err);
                                    ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                                    return;
                                }
                                const messageData = {
                                    type: 'edit_message',
                                    id: messageId,
                                    text,
                                    edited: 1
                                };
                                server.clients.forEach(client => {
                                    if (client.readyState === WebSocket.OPEN && clients.get(client) === username) {
                                        client.send(JSON.stringify(messageData));
                                    }
                                });
                                server.clients.forEach(client => {
                                    if (client.readyState === WebSocket.OPEN && clients.get(client) === to) {
                                        client.send(JSON.stringify(messageData));
                                    }
                                });
                            }
                        );
                    }
                );
            } else if (data.type === 'delete_message') {
                const { username, messageId } = data;
                db.get(
                    'SELECT from_username, to_username FROM messages WHERE id = ? AND deleted = 0',
                    [messageId],
                    (err, row) => {
                        if (err) {
                            console.error('Помилка перевірки повідомлення:', err);
                            ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                            return;
                        }
                        if (!row) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Повідомлення не знайдено або вже видалено' }));
                            return;
                        }
                        if (row.from_username !== username) {
                            ws.send(JSON.stringify({ type: 'error', message: 'Ви не можете видалити це повідомлення' }));
                            return;
                        }
                        db.run(
                            'UPDATE messages SET deleted = 1 WHERE id = ?',
                            [messageId],
                            (err) => {
                                if (err) {
                                    console.error('Помилка видалення повідомлення:', err);
                                    ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
                                    return;
                                }
                                const messageData = {
                                    type: 'delete_message',
                                    id: messageId
                                };
                                server.clients.forEach(client => {
                                    if (client.readyState === WebSocket.OPEN && clients.get(client) === username) {
                                        client.send(JSON.stringify(messageData));
                                    }
                                });
                                server.clients.forEach(client => {
                                    if (client.readyState === WebSocket.OPEN && clients.get(client) === row.to_username) {
                                        client.send(JSON.stringify(messageData));
                                    }
                                });
                            }
                        );
                    }
                );
            }
        } catch (err) {
            console.error('Помилка обробки повідомлення:', err);
            ws.send(JSON.stringify({ type: 'error', message: 'Помилка сервера' }));
        }
    });

    ws.on('close', () => {
        const username = clients.get(ws);
        if (username) {
            users.delete(username);
            clients.delete(ws);
            broadcastUsers();
        }
    });
});

function updateLoginAttempts(username, userAttempts, now) {
    userAttempts.count = (userAttempts.lastAttempt && now - userAttempts.lastAttempt < 5 * 60 * 1000) ? userAttempts.count + 1 : 1;
    userAttempts.lastAttempt = now;
    loginAttempts.set(username, userAttempts);
    db.run('UPDATE users SET attempt_count = ?, last_failed_attempt = ? WHERE username = ?', 
        [userAttempts.count, now, username]);
}

function broadcastUsers() {
    db.all('SELECT username FROM users', [], (err, rows) => {
        if (err) {
            console.error('Помилка отримання контактів:', err);
            return;
        }
        const allUsers = rows.map(row => row.username);
        server.clients.forEach(client => {
            if (client.readyState === WebSocket.OPEN) {
                client.send(JSON.stringify({ type: 'users', users: allUsers }));
            }
        });
    });
}

console.log('Сервер запущено на ws://localhost:3000');