import pymysql
from pymysql.cursors import DictCursor
from config import Config


def get_db_connection():
    return pymysql.connect(
        host=Config.DB_HOST,
        user=Config.DB_USER,
        password=Config.DB_PASSWORD,
        database=Config.DB_NAME,
        port=Config.DB_PORT,
        charset="utf8mb4",
        cursorclass=DictCursor,
        autocommit=False,
    )
