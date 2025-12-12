from app import app, db, User

def view_users():
    with app.app_context():
        users = User.query.all()
        print(f"\n{'ID':<5} {'Name':<20} {'Email':<30} {'Verified':<10}")
        print("-" * 65)
        for user in users:
            print(f"{user.id:<5} {user.name:<20} {user.email:<30} {str(user.is_verified):<10}")
        print("-" * 65)
        print(f"Total Users: {len(users)}\n")

if __name__ == "__main__":
    view_users()
