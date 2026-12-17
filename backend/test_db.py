
from backend.database import (
    test_database_connection as check_database_connection,
)


def test_database_connection():
    version = check_database_connection()
    assert "PostgreSQL" in version


if __name__ == "__main__":
    try:
        version = check_database_connection()
        print("SentinelForge database connected successfully!")
        print(version)

    except Exception as error:
        print("Database connection failed:")
        print(error)
        raise
