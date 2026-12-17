from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from pathlib import Path
from datetime import datetime, timedelta, timezone
import sqlite3
import hashlib
import secrets
import hmac
import jwt


app = FastAPI(
    title="Lina Jewelry API",
    docs_url="/docs",
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# JWT settings
SECRET_KEY = "lina-development-secret-key-change-later"
ALGORITHM = "HS256"


# Database
DB_PATH = Path(__file__).with_name("users.db")


def get_db():
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    return connection


def init_db():
    with get_db() as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
        """)


init_db()


products = [
    {
        "id": 1,
        "name": "Golden Elegance",
        "category": "Колье",
        "price": 8900,
        "image": "/images/product-1.png",
        "description": "Изящное колье с лаконичным дизайном, которое подчёркивает женственность и добавляет образу утончённости. Идеально подходит для повседневных выходов и особенных вечеров.",
    },
    {
        "id": 2,
        "name": "Pearl Dreams",
        "category": "Серьги",
        "price": 6500,
        "image": "/images/earrings.png",
        "description": "Нежные серьги с жемчужным акцентом, созданные для элегантных и романтичных образов. Станут деликатным завершающим штрихом вашего стиля.",
    },
    {
        "id": 3,
        "name": "Minimal Ring",
        "category": "Кольца",
        "price": 4900,
        "image": "/images/rings.png",
        "description": "Минималистичное кольцо с выразительной простотой формы. Универсальное украшение, которое гармонично сочетается с другими аксессуарами.",
    },
    {
        "id": 4,
        "name": "Golden Touch",
        "category": "Браслеты",
        "price": 7200,
        "image": "/images/bracelets.png",
        "description": "Изящный браслет с элегантными деталями. Прекрасно смотрится самостоятельно и в сочетании с другими украшениями.",
    },
    {
        "id": 5,
        "name": "Golden Necklace",
        "category": "Колье",
        "price": 9500,
        "image": "/images/product-1.png",
        "description": "Элегантное колье для тех, кто ценит сдержанную роскошь. Лаконичный дизайн позволяет сочетать его с разными стилями одежды.",
    },
    {
        "id": 6,
        "name": "Golden Bracelet",
        "category": "Браслеты",
        "price": 7900,
        "image": "/images/product-2.png",
        "description": "Утончённый браслет, который добавляет образу лёгкий акцент и подчёркивает индивидуальность без лишней выразительности.",
    },
    {
        "id": 7,
        "name": "Pearl Earrings",
        "category": "Серьги",
        "price": 6900,
        "image": "/images/product-3.png",
        "description": "Серьги с нежным жемчужным настроением, которые придают образу мягкость и изысканность. Подходят для повседневных и вечерних образов.",
    },
]

# Request models
class RegisterRequest(BaseModel):
    name: str
    email: str
    password: str


class LoginRequest(BaseModel):
    email: str
    password: str


# Password hashing
def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    )

    return salt.hex() + ":" + password_hash.hex()


def verify_password(password: str, stored_hash: str) -> bool:
    salt_hex, hash_hex = stored_hash.split(":")
    salt = bytes.fromhex(salt_hex)

    password_hash = hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=2**14,
        r=8,
        p=1,
    )

    return hmac.compare_digest(
        password_hash.hex(),
        hash_hex,
    )


# Create JWT token
def create_access_token(user_id: int) -> str:
    expires = datetime.now(timezone.utc) + timedelta(hours=1)

    payload = {
        "sub": str(user_id),
        "exp": expires,
    }

    return jwt.encode(
        payload,
        SECRET_KEY,
        algorithm=ALGORITHM,
    )


# Get current user
def get_current_user(
    authorization: str | None = Header(default=None),
):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(
            status_code=401,
            detail="Authorization token is missing",
        )

    token = authorization.replace("Bearer ", "", 1)

    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=[ALGORITHM],
        )

        user_id = int(payload["sub"])

    except (jwt.InvalidTokenError, ValueError, KeyError):
        raise HTTPException(
            status_code=401,
            detail="Invalid or expired token",
        )

    with get_db() as connection:
        user = connection.execute(
            "SELECT id, name, email FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()

    if user is None:
        raise HTTPException(
            status_code=401,
            detail="User not found",
        )

    return dict(user)


# Home
@app.get("/")
def home():
    return {"message": "Lina API is working"}


# Products
@app.get("/api/products")
def get_products():
    return products


@app.get("/api/products/{product_id}")
def get_product(product_id: int):
    for product in products:
        if product["id"] == product_id:
            return product

    raise HTTPException(
        status_code=404,
        detail="Product not found",
    )


# Registration
@app.post("/api/auth/register")
def register(data: RegisterRequest):
    name = data.name.strip()
    email = data.email.strip().lower()

    if not name or not email:
        raise HTTPException(
            status_code=400,
            detail="Name and email are required",
        )

    if len(data.password) < 6:
        raise HTTPException(
            status_code=400,
            detail="Password must contain at least 6 characters",
        )

    password_hash = hash_password(data.password)

    try:
        with get_db() as connection:
            cursor = connection.execute(
                """
                INSERT INTO users (name, email, password_hash)
                VALUES (?, ?, ?)
                """,
                (name, email, password_hash),
            )

            user_id = cursor.lastrowid

    except sqlite3.IntegrityError:
        raise HTTPException(
            status_code=400,
            detail="This email is already registered",
        )

    return {
        "message": "Registration successful",
        "user": {
            "id": user_id,
            "name": name,
            "email": email,
        },
    }


# Login
@app.post("/api/auth/login")
def login(data: LoginRequest):
    email = data.email.strip().lower()

    with get_db() as connection:
        user = connection.execute(
            "SELECT * FROM users WHERE email = ?",
            (email,),
        ).fetchone()

    if user is None or not verify_password(
        data.password,
        user["password_hash"],
    ):
        raise HTTPException(
            status_code=401,
            detail="Incorrect email or password",
        )

    token = create_access_token(user["id"])

    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": user["id"],
            "name": user["name"],
            "email": user["email"],
        },
    }


# Get profile of authorized user
@app.get("/api/auth/me")
def get_me(user: dict = Depends(get_current_user)):
    return user
