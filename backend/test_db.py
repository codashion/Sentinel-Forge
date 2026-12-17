
from database import test_database_connection

try:
    version = test_database_connection()
    print("SentinelForge database connected successfully!")
    print(version)

except Exception as error:
    print("Database connection failed:")
    print(error)
