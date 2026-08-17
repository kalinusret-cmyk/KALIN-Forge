const express = require("express");
const fs = require("fs");
const path = require("path");
const crypto = require("crypto");

const app = express();
const PORT = process.env.PORT || 3000;

/* =========================================================
   DOSYALAR
========================================================= */

const DIR = path.join(__dirname, "data");

const SUPPORT = path.join(DIR, "support.json");
const IDEAS = path.join(DIR, "ideas.json");
const USERS = path.join(DIR, "users.json");

/* =========================================================
   ADMIN
========================================================= */

const ADMIN_PASSWORD =
    process.env.ADMIN_PASSWORD;

const SESSION_SECRET =
    process.env.SESSION_SECRET ||
    crypto.randomBytes(32).toString("hex");

const SESSION_MS =
    24 * 60 * 60 * 1000;

const USER_SESSION_MS =
    30 * 24 * 60 * 60 * 1000;

const adminSessions = new Map();
const userSessions = new Map();

/* =========================================================
   VERİ KLASÖRÜ
========================================================= */

fs.mkdirSync(DIR, {
    recursive: true
});

for (const file of [
    SUPPORT,
    IDEAS,
    USERS
]) {

    if (!fs.existsSync(file)) {

        fs.writeFileSync(
            file,
            "[]",
            "utf8"
        );

    }

}

/* =========================================================
   EXPRESS
========================================================= */

app.use(
    express.json({
        limit: "32kb"
    })
);

app.use(
    express.static(
        path.join(
            __dirname,
            "public"
        )
    )
);

/* =========================================================
   YARDIMCI FONKSİYONLAR
========================================================= */

function read(file) {

    try {

        const data =
            fs.readFileSync(
                file,
                "utf8"
            );

        const parsed =
            JSON.parse(data);

        return Array.isArray(parsed)
            ? parsed
            : [];

    } catch {

        return [];

    }

}

function write(file, data) {

    fs.writeFileSync(
        file,
        JSON.stringify(
            data,
            null,
            2
        ),
        "utf8"
    );

}

function id(prefix) {

    return (
        prefix +
        "-" +
        Date.now()
            .toString(36)
            .toUpperCase() +
        "-" +
        crypto.randomBytes(4)
            .toString("hex")
            .toUpperCase()
    );

}

function clean(value, maxLength) {

    return String(
        value || ""
    )
        .trim()
        .slice(
            0,
            maxLength
        );

}

function ip(req) {

    return String(
        req.headers["x-forwarded-for"] ||
        req.ip ||
        ""
    )
        .split(",")[0]
        .trim();

}

function normalizeEmail(value) {

    return clean(
        value,
        120
    )
        .toLowerCase();

}

function normalizeUsername(value) {

    return clean(
        value,
        32
    );

}

/* =========================================================
   ŞİFRE HASH
========================================================= */

function hashPassword(password) {

    const salt =
        crypto
            .randomBytes(16)
            .toString("hex");

    const hash =
        crypto
            .scryptSync(
                password,
                salt,
                64
            )
            .toString("hex");

    return {
        salt,
        hash
    };

}

function verifyPassword(
    password,
    salt,
    correctHash
) {

    try {

        const hash =
            crypto
                .scryptSync(
                    password,
                    salt,
                    64
                )
                .toString("hex");

        return crypto.timingSafeEqual(
            Buffer.from(hash, "hex"),
            Buffer.from(correctHash, "hex")
        );

    } catch {

        return false;

    }

}

/* =========================================================
   COOKIE
========================================================= */

function parseCookies(req) {

    const raw =
        req.headers.cookie || "";

    const cookies = {};

    raw
        .split(";")
        .map(
            item => item.trim()
        )
        .filter(Boolean)
        .forEach(item => {

            const index =
                item.indexOf("=");

            if (index < 1) {
                return;
            }

            const key =
                item.slice(
                    0,
                    index
                );

            const value =
                item.slice(
                    index + 1
                );

            try {

                cookies[key] =
                    decodeURIComponent(value);

            } catch {

                cookies[key] =
                    value;

            }

        });

    return cookies;

}

function createToken() {

    return crypto
        .createHmac(
            "sha256",
            SESSION_SECRET
        )
        .update(
            crypto.randomBytes(48)
        )
        .digest("hex");

}

function setCookie(
    res,
    name,
    value,
    maxAge
) {

    const secure =
        process.env.NODE_ENV === "production"
            ? "; Secure"
            : "";

    res.setHeader(
        "Set-Cookie",
        `${name}=${encodeURIComponent(value)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${Math.floor(maxAge / 1000)}${secure}`
    );

}

function clearCookie(
    res,
    name
) {

    const secure =
        process.env.NODE_ENV === "production"
            ? "; Secure"
            : "";

    res.setHeader(
        "Set-Cookie",
        `${name}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}`
    );

}

/* =========================================================
   USER SESSION
========================================================= */

function getUserFromRequest(req) {

    const token =
        parseCookies(req)
            .kalin_user;

    if (!token) {
        return null;
    }

    const session =
        userSessions.get(token);

    if (!session) {
        return null;
    }

    if (
        session.expires <
        Date.now()
    ) {

        userSessions.delete(token);

        return null;

    }

    const users =
        read(USERS);

    const user =
        users.find(
            item =>
                item.id ===
                session.userId
        );

    if (!user) {

        userSessions.delete(token);

        return null;

    }

    return {
        id: user.id,
        username: user.username,
        email: user.email
    };

}

function userAuth(
    req,
    res,
    next
) {

    const user =
        getUserFromRequest(req);

    if (!user) {

        return res
            .status(401)
            .json({
                ok: false,
                error:
                    "Giriş yapman gerekiyor."
            });

    }

    req.user =
        user;

    next();

}

/* =========================================================
   ADMIN AUTH
========================================================= */

function adminAuth(
    req,
    res,
    next
) {

    const token =
        parseCookies(req)
            .kalin_admin;

    const session =
        adminSessions.get(token);

    if (
        !session ||
        session.expires <
        Date.now()
    ) {

        if (token) {

            adminSessions.delete(
                token
            );

        }

        return res
            .status(401)
            .json({
                ok: false,
                error:
                    "Admin girişi gerekli."
            });

    }

    next();

}

/* =========================================================
   RATE LIMIT
========================================================= */

function rateLimit(
    maxAttempts,
    windowMs
) {

    const attempts =
        new Map();

    return function(
        req,
        res,
        next
    ) {

        const key =
            ip(req);

        const now =
            Date.now();

        const item =
            attempts.get(key) || {
                start: now,
                count: 0
            };

        if (
            now - item.start >
            windowMs
        ) {

            item.start =
                now;

            item.count =
                0;

        }

        item.count++;

        attempts.set(
            key,
            item
        );

        if (
            item.count >
            maxAttempts
        ) {

            return res
                .status(429)
                .json({
                    ok: false,
                    error:
                        "Çok fazla deneme yaptın. Bir süre sonra tekrar dene."
                });

        }

        next();

    };

}

/* =========================================================
   KAYIT OL
========================================================= */

app.post(
    "/api/register",
    rateLimit(
        15,
        15 * 60 * 1000
    ),
    function(
        req,
        res
    ) {

        const username =
            normalizeUsername(
                req.body.username
            );

        const email =
            normalizeEmail(
                req.body.email
            );

        const password =
            String(
                req.body.password || ""
            );

        const confirmPassword =
            String(
                req.body.confirmPassword || ""
            );

        if (
            username.length < 3 ||
            username.length > 32
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Kullanıcı adı 3 ile 32 karakter arasında olmalı."
                });

        }

        if (
            !/^[a-zA-Z0-9_.-ğüşıöçĞÜŞİÖÇ ]+$/.test(
                username
            )
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Kullanıcı adında geçersiz karakter var."
                });

        }

        if (
            !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(
                email
            )
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Geçerli bir e-posta adresi gir."
                });

        }

        if (
            password.length < 8
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Şifre en az 8 karakter olmalı."
                });

        }

        if (
            password.length > 200
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Şifre çok uzun."
                });

        }

        if (
            password !==
            confirmPassword
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Şifreler birbiriyle aynı değil."
                });

        }

        const users =
            read(USERS);

        const emailExists =
            users.some(
                user =>
                    user.email ===
                    email
            );

        if (emailExists) {

            return res
                .status(409)
                .json({
                    ok: false,
                    error:
                        "Bu e-posta ile zaten bir hesap var."
                });

        }

        const usernameExists =
            users.some(
                user =>
                    user.username
                        .toLowerCase() ===
                    username
                        .toLowerCase()
            );

        if (usernameExists) {

            return res
                .status(409)
                .json({
                    ok: false,
                    error:
                        "Bu kullanıcı adı zaten kullanılıyor."
                });

        }

        const passwordData =
            hashPassword(
                password
            );

        const user = {

            id:
                id("USR"),

            username:
                username,

            email:
                email,

            passwordHash:
                passwordData.hash,

            passwordSalt:
                passwordData.salt,

            createdAt:
                Date.now()

        };

        users.push(user);

        write(
            USERS,
            users
        );

        const token =
            createToken();

        userSessions.set(
            token,
            {
                userId:
                    user.id,

                expires:
                    Date.now() +
                    USER_SESSION_MS
            }
        );

        setCookie(
            res,
            "kalin_user",
            token,
            USER_SESSION_MS
        );

        res.json({
            ok: true,

            message:
                "Hesabın başarıyla oluşturuldu.",

            user: {
                id:
                    user.id,

                username:
                    user.username,

                email:
                    user.email
            }
        });

    }
);

/* =========================================================
   GİRİŞ
========================================================= */

app.post(
    "/api/login",
    rateLimit(
        15,
        15 * 60 * 1000
    ),
    function(
        req,
        res
    ) {

        const email =
            normalizeEmail(
                req.body.email
            );

        const password =
            String(
                req.body.password || ""
            );

        const users =
            read(USERS);

        const user =
            users.find(
                item =>
                    item.email ===
                    email
            );

        if (
            !user ||
            !verifyPassword(
                password,
                user.passwordSalt,
                user.passwordHash
            )
        ) {

            return res
                .status(401)
                .json({
                    ok: false,
                    error:
                        "E-posta veya şifre yanlış."
                });

        }

        const token =
            createToken();

        userSessions.set(
            token,
            {
                userId:
                    user.id,

                expires:
                    Date.now() +
                    USER_SESSION_MS
            }
        );

        setCookie(
            res,
            "kalin_user",
            token,
            USER_SESSION_MS
        );

        res.json({
            ok: true,

            message:
                "Giriş başarılı.",

            user: {
                id:
                    user.id,

                username:
                    user.username,

                email:
                    user.email
            }
        });

    }
);

/* =========================================================
   KULLANICI BİLGİSİ
========================================================= */

app.get(
    "/api/me",
    function(
        req,
        res
    ) {

        const user =
            getUserFromRequest(req);

        if (!user) {

            return res.json({
                ok: true,
                loggedIn: false,
                user: null
            });

        }

        res.json({
            ok: true,
            loggedIn: true,
            user
        });

    }
);

/* =========================================================
   KULLANICI ÇIKIŞ
========================================================= */

app.post(
    "/api/logout",
    function(
        req,
        res
    ) {

        const token =
            parseCookies(req)
                .kalin_user;

        if (token) {

            userSessions.delete(
                token
            );

        }

        clearCookie(
            res,
            "kalin_user"
        );

        res.json({
            ok: true,
            message:
                "Çıkış yapıldı."
        });

    }
);

/* =========================================================
   ADMIN GİRİŞ
========================================================= */

app.post(
    "/api/admin/login",
    rateLimit(
        10,
        15 * 60 * 1000
    ),
    function(
        req,
        res
    ) {

        const password =
            String(
                req.body.password || ""
            );

        if (
            password.length > 500 ||
            password !== ADMIN_PASSWORD
        ) {

            return res
                .status(401)
                .json({
                    ok: false,
                    error:
                        "Şifre yanlış."
                });

        }

        const token =
            createToken();

        adminSessions.set(
            token,
            {
                expires:
                    Date.now() +
                    SESSION_MS
            }
        );

        setCookie(
            res,
            "kalin_admin",
            token,
            SESSION_MS
        );

        res.json({
            ok: true,
            message:
                "Giriş başarılı."
        });

    }
);

/* =========================================================
   ADMIN ÇIKIŞ
========================================================= */

app.post(
    "/api/admin/logout",
    function(
        req,
        res
    ) {

        const token =
            parseCookies(req)
                .kalin_admin;

        if (token) {

            adminSessions.delete(
                token
            );

        }

        clearCookie(
            res,
            "kalin_admin"
        );

        res.json({
            ok: true
        });

    }
);

/* =========================================================
   ADMIN OTURUM
========================================================= */

app.get(
    "/api/admin/me",
    adminAuth,
    function(
        req,
        res
    ) {

        res.json({
            ok: true
        });

    }
);

/* =========================================================
   DESTEK GÖNDER
========================================================= */

app.post(
    "/api/support",
    function(
        req,
        res
    ) {

        const title =
            clean(
                req.body.title,
                120
            );

        const message =
            clean(
                req.body.message,
                2000
            );

        const loggedUser =
            getUserFromRequest(req);

        const requestedUsername =
            clean(
                req.body.username,
                40
            );

        const username =
            loggedUser
                ? loggedUser.username
                : (
                    requestedUsername ||
                    "Anonim"
                );

        if (
            title.length < 3 ||
            message.length < 10
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Konu en az 3, mesaj en az 10 karakter olmalı."
                });

        }

        const all =
            read(SUPPORT);

        const key =
            loggedUser
                ? "USER:" +
                  loggedUser.id
                : "IP:" +
                  ip(req);

        const last =
            [...all]
                .reverse()
                .find(
                    item =>
                        item.clientKey ===
                        key
                );

        const cooldown =
            8 * 60 * 60 * 1000;

        if (
            last &&
            Date.now() -
            last.createdAt <
            cooldown
        ) {

            const left =
                cooldown -
                (
                    Date.now() -
                    last.createdAt
                );

            return res
                .status(429)
                .json({
                    ok: false,
                    error:
                        "Yeni destek talebi için 8 saatlik bekleme süresi devam ediyor.",
                    remainingMs:
                        left
                });

        }

        const item = {

            id:
                id("SUP"),

            username,

            title,

            message,

            status:
                "Bekliyor",

            createdAt:
                Date.now(),

            clientKey:
                key

        };

        all.push(item);

        write(
            SUPPORT,
            all
        );

        res.json({
            ok: true,

            id:
                item.id,

            message:
                "Destek talebin oluşturuldu."
        });

    }
);

/* =========================================================
   FİKİR GÖNDER
========================================================= */

app.post(
    "/api/idea",
    function(
        req,
        res
    ) {

        const title =
            clean(
                req.body.title,
                120
            );

        const message =
            clean(
                req.body.message,
                2000
            );

        const loggedUser =
            getUserFromRequest(req);

        const requestedUsername =
            clean(
                req.body.username,
                40
            );

        const username =
            loggedUser
                ? loggedUser.username
                : (
                    requestedUsername ||
                    "Anonim"
                );

        if (
            title.length < 3 ||
            message.length < 10
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Başlık en az 3, fikir en az 10 karakter olmalı."
                });

        }

        const all =
            read(IDEAS);

        const item = {

            id:
                id("IDEA"),

            username,

            title,

            message,

            status:
                "Yeni",

            createdAt:
                Date.now()

        };

        all.push(item);

        write(
            IDEAS,
            all
        );

        res.json({
            ok: true,

            id:
                item.id,

            message:
                "Fikrin gönderildi."
        });

    }
);

/* =========================================================
   ADMIN DESTEKLER
========================================================= */

app.get(
    "/api/admin/support",
    adminAuth,
    function(
        req,
        res
    ) {

        const supports =
            read(SUPPORT)
                .map(item => {

                    const {
                        clientKey,
                        ...safeItem
                    } = item;

                    return safeItem;

                })
                .reverse();

        res.json(
            supports
        );

    }
);

/* =========================================================
   ADMIN FİKİRLER
========================================================= */

app.get(
    "/api/admin/ideas",
    adminAuth,
    function(
        req,
        res
    ) {

        res.json(
            read(IDEAS)
                .reverse()
        );

    }
);

/* =========================================================
   DESTEK DURUMU
========================================================= */

app.patch(
    "/api/admin/support/:id",
    adminAuth,
    function(
        req,
        res
    ) {

        const allowed = [
            "Bekliyor",
            "İnceleniyor",
            "Çözüldü"
        ];

        const status =
            clean(
                req.body.status,
                30
            );

        if (
            !allowed.includes(
                status
            )
        ) {

            return res
                .status(400)
                .json({
                    ok: false,
                    error:
                        "Geçersiz durum."
                });

        }

        const all =
            read(SUPPORT);

        const item =
            all.find(
                item =>
                    item.id ===
                    req.params.id
            );

        if (!item) {

            return res
                .status(404)
                .json({
                    ok: false,
                    error:
                        "Talep bulunamadı."
                });

        }

        item.status =
            status;

        write(
            SUPPORT,
            all
        );

        res.json({
            ok: true
        });

    }
);

/* =========================================================
   DESTEK SİL
========================================================= */

app.delete(
    "/api/admin/support/:id",
    adminAuth,
    function(
        req,
        res
    ) {

        const all =
            read(SUPPORT);

        const next =
            all.filter(
                item =>
                    item.id !==
                    req.params.id
            );

        if (
            next.length ===
            all.length
        ) {

            return res
                .status(404)
                .json({
                    ok: false,
                    error:
                        "Talep bulunamadı."
                });

        }

        write(
            SUPPORT,
            next
        );

        res.json({
            ok: true
        });

    }
);

/* =========================================================
   FİKİR SİL
========================================================= */

app.delete(
    "/api/admin/ideas/:id",
    adminAuth,
    function(
        req,
        res
    ) {

        const all =
            read(IDEAS);

        const next =
            all.filter(
                item =>
                    item.id !==
                    req.params.id
            );

        if (
            next.length ===
            all.length
        ) {

            return res
                .status(404)
                .json({
                    ok: false,
                    error:
                        "Fikir bulunamadı."
                });

        }

        write(
            IDEAS,
            next
        );

        res.json({
            ok: true
        });

    }
);

/* =========================================================
   ADMIN SAYFASI
========================================================= */

app.get(
    "/admin",
    function(
        req,
        res
    ) {

        res.sendFile(
            path.join(
                __dirname,
                "public",
                "admin.html"
            )
        );

    }
);

/* =========================================================
   DİĞER SAYFALAR
========================================================= */

app.get(
    "/{*splat}",
    function(
        req,
        res
    ) {

        res.sendFile(
            path.join(
                __dirname,
                "public",
                "index.html"
            )
        );

    }
);

/* =========================================================
   SUNUCUYU BAŞLAT
========================================================= */

app.listen(
    PORT,
    function() {

        console.log(
            "=========================================="
        );

        console.log(
            "KALİN Forge çalışıyor!"
        );

        console.log(
            "Site: http://localhost:" +
            PORT
        );

        console.log(
            "Admin: http://localhost:" +
            PORT +
            "/admin"
        );

        console.log(
            "=========================================="
        );

    }
);