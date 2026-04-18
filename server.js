const express = require('express');
const http = require('http');
const { Server } = require('socket.io');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const path = require('path');

const app = express();
const server = http.createServer(app);
const io = new Server(server, { cors: { origin: '*' } });

app.use(express.static('public'));
app.use(express.json());

// ─────────────────────────────────────────────
// DATABASE SETUP
// Data is stored in ./bustrack.db (SQLite file on disk, same folder as server.js)
// Tables: routes, drivers, location_history
// ─────────────────────────────────────────────
const db = new Database('./bustrack.db');

db.exec(`
  CREATE TABLE IF NOT EXISTS routes (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    route_id      TEXT UNIQUE NOT NULL,
    name          TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    INTEGER DEFAULT (strftime('%s','now'))
  );

  CREATE TABLE IF NOT EXISTS drivers (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL,
    bus_no        TEXT NOT NULL,
    route_id      TEXT NOT NULL,
    username      TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    created_at    INTEGER DEFAULT (strftime('%s','now'))
  );

  CREATE TABLE IF NOT EXISTS location_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    route_id    TEXT NOT NULL,
    driver_id   INTEGER NOT NULL,
    driver_name TEXT NOT NULL,
    bus_no      TEXT NOT NULL,
    lat         REAL NOT NULL,
    lng         REAL NOT NULL,
    accuracy    REAL,
    speed_kmh   REAL,
    timestamp   INTEGER NOT NULL
  );

  CREATE INDEX IF NOT EXISTS idx_history_route_time
    ON location_history(route_id, timestamp);

  CREATE INDEX IF NOT EXISTS idx_history_driver_time
    ON location_history(driver_id, timestamp);
`);

// Clean up history older than 12 hours every 10 minutes
setInterval(() => {
  const cutoff = Math.floor(Date.now() / 1000) - 12 * 3600;
  db.prepare('DELETE FROM location_history WHERE timestamp < ?').run(cutoff);
}, 10 * 60 * 1000);


// ─────────────────────────────────────────────
// REST API — DRIVER AUTH
// ─────────────────────────────────────────────

// Register a NEW driver account (also creates route if needed)
app.post('/api/driver/register', (req, res) => {
  const { routeName, routeId, routePassword, driverName, busNo, username, password } = req.body;
  if (!routeName || !routeId || !routePassword || !driverName || !busNo || !username || !password) {
    return res.status(400).json({ error: 'All fields required' });
  }
  if (username.length < 3) return res.status(400).json({ error: 'Username must be at least 3 characters' });
  if (password.length < 4) return res.status(400).json({ error: 'Password must be at least 4 characters' });

  const cleanRouteId = routeId.trim().toLowerCase().replace(/\s+/g, '-');
  const cleanUsername = username.trim().toLowerCase();

  try {
    // Check username uniqueness globally
    const existingUser = db.prepare('SELECT id FROM drivers WHERE username = ?').get(cleanUsername);
    if (existingUser) return res.status(409).json({ error: 'Username already taken. Choose another.' });

    // Check/create route
    const existingRoute = db.prepare('SELECT * FROM routes WHERE route_id = ?').get(cleanRouteId);
    if (existingRoute) {
      const match = bcrypt.compareSync(routePassword, existingRoute.password_hash);
      if (!match) return res.status(403).json({ error: 'Wrong route password. Route already exists.' });
    } else {
      const hash = bcrypt.hashSync(routePassword, 8);
      db.prepare('INSERT INTO routes (route_id, name, password_hash) VALUES (?, ?, ?)').run(cleanRouteId, routeName, hash);
    }

    // Register driver with their own personal credentials
    const driverPassHash = bcrypt.hashSync(password, 8);
    const result = db.prepare(
      'INSERT INTO drivers (name, bus_no, route_id, username, password_hash) VALUES (?, ?, ?, ?, ?)'
    ).run(driverName, busNo, cleanRouteId, cleanUsername, driverPassHash);

    res.json({
      success: true,
      driverId: result.lastInsertRowid,
      driverName,
      busNo,
      routeId: cleanRouteId,
      routeName: existingRoute ? existingRoute.name : routeName,
      username: cleanUsername
    });
  } catch (err) {
    res.status(500).json({ error: err.message });
  }
});

// Login existing driver with their personal username + password
app.post('/api/driver/login', (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'Username and password required' });

  const cleanUsername = username.trim().toLowerCase();
  const driver = db.prepare('SELECT * FROM drivers WHERE username = ?').get(cleanUsername);
  if (!driver) return res.status(404).json({ error: 'Username not found' });

  const match = bcrypt.compareSync(password, driver.password_hash);
  if (!match) return res.status(403).json({ error: 'Wrong password' });

  const route = db.prepare('SELECT * FROM routes WHERE route_id = ?').get(driver.route_id);

  res.json({
    success: true,
    driverId: driver.id,
    driverName: driver.name,
    busNo: driver.bus_no,
    routeId: driver.route_id,
    routeName: route ? route.name : driver.route_id,
    username: driver.username
  });
});


// ─────────────────────────────────────────────
// REST API — COMMUTER
// ─────────────────────────────────────────────

app.post('/api/join-route', (req, res) => {
  const { routeId, password } = req.body;
  if (!routeId || !password) return res.status(400).json({ error: 'Fields required' });

  const cleanId = routeId.trim().toLowerCase().replace(/\s+/g, '-');
  const route = db.prepare('SELECT * FROM routes WHERE route_id = ?').get(cleanId);
  if (!route) return res.status(404).json({ error: 'Route not found' });

  const match = bcrypt.compareSync(password, route.password_hash);
  if (!match) return res.status(403).json({ error: 'Wrong password' });

  res.json({ success: true, routeId: cleanId, routeName: route.name });
});

// History for a route (last 12h) — verified by route password
app.get('/api/history/:routeId', (req, res) => {
  const { routeId } = req.params;
  const { password } = req.query;

  const route = db.prepare('SELECT * FROM routes WHERE route_id = ?').get(routeId);
  if (!route) return res.status(404).json({ error: 'Route not found' });

  const match = bcrypt.compareSync(password, route.password_hash);
  if (!match) return res.status(403).json({ error: 'Wrong password' });

  const cutoff = Math.floor(Date.now() / 1000) - 12 * 3600;
  const rows = db.prepare(
    'SELECT * FROM location_history WHERE route_id = ? AND timestamp > ? ORDER BY timestamp ASC'
  ).all(routeId, cutoff);

  res.json({ success: true, history: rows });
});

// List all routes
app.get('/api/routes', (req, res) => {
  const routes = db.prepare('SELECT route_id, name FROM routes ORDER BY name').all();
  res.json({ routes });
});


// ─────────────────────────────────────────────
// SOCKET.IO — REAL-TIME
// ─────────────────────────────────────────────
const driverSessions = {};

io.on('connection', (socket) => {
  let myRouteId = null;
  let myDriverId = null;
  let myRole = null;

  socket.on('driver:start', ({ routeId, driverId, driverName, busNo }) => {
    myRouteId = routeId;
    myDriverId = driverId;
    myRole = 'driver';
    socket.join(`route:${routeId}`);

    if (!driverSessions[routeId]) driverSessions[routeId] = {};
    driverSessions[routeId][driverId] = {
      name: driverName, busNo,
      lastLat: null, lastLng: null, lastTime: null,
      speedHistory: []
    };
  });

  socket.on('driver:location', ({ routeId, driverId, driverName, busNo, lat, lng, accuracy }) => {
    if (!routeId || !driverId) return;

    const now = Math.floor(Date.now() / 1000);
    const session = driverSessions[routeId]?.[driverId];
    let speedKmh = 0;

    if (session?.lastLat != null) {
      const dist = getDistance(session.lastLat, session.lastLng, lat, lng);
      const timeDiff = (now - session.lastTime) / 3600;
      if (timeDiff > 0) {
        const rawSpeed = dist / timeDiff;
        if (rawSpeed < 120) {
          session.speedHistory.push(rawSpeed);
          if (session.speedHistory.length > 20) session.speedHistory.shift();
        }
      }
    }

    if (session) {
      session.lastLat = lat;
      session.lastLng = lng;
      session.lastTime = now;
      speedKmh = session.speedHistory.length > 0
        ? session.speedHistory.reduce((a, b) => a + b) / session.speedHistory.length
        : 0;
    }

    db.prepare(`
      INSERT INTO location_history (route_id, driver_id, driver_name, bus_no, lat, lng, accuracy, speed_kmh, timestamp)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
    `).run(routeId, driverId, driverName, busNo, lat, lng, accuracy || 0, speedKmh, now);

    io.to(`route:${routeId}`).emit('bus:update', {
      driverId, driverName, busNo, lat, lng,
      accuracy: accuracy || 0,
      speedKmh,
      isMoving: speedKmh > 2,
      timestamp: now
    });
  });

  socket.on('commuter:join', ({ routeId }) => {
    myRouteId = routeId;
    myRole = 'commuter';
    socket.join(`route:${routeId}`);

    if (driverSessions[routeId]) {
      Object.entries(driverSessions[routeId]).forEach(([dId, session]) => {
        if (session.lastLat != null) {
          socket.emit('bus:update', {
            driverId: dId,
            driverName: session.name,
            busNo: session.busNo,
            lat: session.lastLat,
            lng: session.lastLng,
            speedKmh: session.speedHistory.length > 0
              ? session.speedHistory.reduce((a, b) => a + b) / session.speedHistory.length : 0,
            timestamp: session.lastTime
          });
        }
      });
    }
  });

  socket.on('disconnect', () => {
    if (myRole === 'driver' && myRouteId && myDriverId) {
      if (driverSessions[myRouteId]) delete driverSessions[myRouteId][myDriverId];
      io.to(`route:${myRouteId}`).emit('bus:offline', { driverId: myDriverId });
    }
  });
});


function getDistance(lat1, lng1, lat2, lng2) {
  const R = 6371;
  const dLat = (lat2 - lat1) * Math.PI / 180;
  const dLng = (lng2 - lng1) * Math.PI / 180;
  const a = Math.sin(dLat / 2) ** 2 +
    Math.cos(lat1 * Math.PI / 180) * Math.cos(lat2 * Math.PI / 180) *
    Math.sin(dLng / 2) ** 2;
  return R * 2 * Math.atan2(Math.sqrt(a), Math.sqrt(1 - a));
}

const PORT = process.env.PORT || 3000;
server.listen(PORT, () => console.log(`✅ BusTrack v3 running on port ${PORT}`));
