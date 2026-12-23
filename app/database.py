import sqlite3

DATABASE_FILE = "items.db"


def create_tables(connection: sqlite3.Connection) -> None:
    connection.execute(
        """
        CREATE TABLE IF NOT EXISTS items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            description TEXT
        )
        """
    )
    connection.commit()


def connect(database: str = DATABASE_FILE) -> sqlite3.Connection:
    # FastAPI may use the connection from another thread of the same request
    connection = sqlite3.connect(database, check_same_thread=False)
    connection.row_factory = sqlite3.Row  # read columns by name
    return connection


def get_db():
    """Open one connection per request and always close it."""
    connection = connect()
    try:
        yield connection
    finally:
        connection.close()
