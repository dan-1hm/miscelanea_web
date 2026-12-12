import os


class Config:
    SECRET_KEY = os.getenv(
        "SECRET_KEY", "clave_secreta_miscelanea_cambiar_en_produccion"
    )
    DB_HOST = os.getenv("DB_HOST", "localhost")
    DB_USER = os.getenv("DB_USER", "root")
    DB_PASSWORD = os.getenv("DB_PASSWORD", "")  # Coloca tu contraseña de MariaDB/XAMPP si tienes una
    DB_NAME = os.getenv("DB_NAME", "miscelanea_db")
    DB_PORT = int(os.getenv("DB_PORT", "3306"))

    # Configuración SMTP opcional para verificación de cuenta por correo.
    # Mientras SMTP_HOST / SMTP_USER / SMTP_PASSWORD no estén definidos en .env,
    # el registro usa validación de formato + registros MX y activa la cuenta sin bloquear el acceso local.
    SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
    SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
    SMTP_USER = os.getenv("SMTP_USER", "").strip()
    SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "").strip()
    SMTP_FROM = os.getenv("SMTP_FROM", "").strip()
    SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "1").strip() != "0"
