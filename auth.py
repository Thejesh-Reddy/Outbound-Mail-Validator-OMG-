"""Single Authorization endpoint for registration, login, profile and logout."""

from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, EmailStr, Field, StrictInt, StrictStr
from sqlalchemy.exc import IntegrityError
from sqlalchemy import or_
from typing import Annotated, Literal
import jwt

from database import AuthSession, SessionLocal, User, utc_now_naive
from security import (
    hash_password,
    verify_password,
    create_access_token,
    decode_access_token,
    hash_session_id,
)

router = APIRouter(tags=["Authorization"])
bearer = HTTPBearer(auto_error=False)

class SessionExpiredError(Exception):
    """Raised whenever a bearer token is missing, malformed, expired, or
    belongs to a revoked/invalid session.
 
    Access tokens are only valid for one hour (see
    ``OMG_ACCESS_TOKEN_EXPIRE_MINUTES`` in security.py). Once that hour has
    passed, every request made with the old token must fail with the
    ``SESSION_EXPIRED`` status handled in app.py, regardless of which
    specific validation step detected the problem.
    """
 
    def __init__(self, message: str = "Your session has expired. Please log in again."):
        self.message = message
        super().__init__(message)

class AuthorizationActionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class RegisterAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["register"]
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class LoginAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["login"]
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ProfileAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["profile"]


class LogoutAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["logout"]


class AddUserAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["add_user"]
    name: str = Field(min_length=2, max_length=100)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)


class ForgotPasswordAuthorizationRequest(AuthorizationActionRequest):
    action: Literal["forgot_password"]
    email: EmailStr
    new_password: str = Field(min_length=1, max_length=128)
    confirm_password: str = Field(min_length=1, max_length=128)


AuthorizationRequest = Annotated[
    RegisterAuthorizationRequest
    | LoginAuthorizationRequest
    | ProfileAuthorizationRequest
    | LogoutAuthorizationRequest
    | AddUserAuthorizationRequest
    | ForgotPasswordAuthorizationRequest,
    Field(discriminator="action"),
]


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    """Validate JWT and confirm that its MySQL session is active."""

    if credentials is None or credentials.scheme.lower() != "bearer":
        raise SessionExpiredError("Bearer access token required")

    try:
        payload = decode_access_token(credentials.credentials)

        user_id = int(payload["sub"])
        email = payload["email"]
        jti = payload["jti"]
        token_account_id = str(payload.get("account_id", user_id))
        with SessionLocal() as db:
            session = db.query(AuthSession).filter(
                AuthSession.account_id == token_account_id,
                AuthSession.user_id == int(user_id),
                AuthSession.token == hash_session_id(jti),
                AuthSession.expires_at > utc_now_naive(),
            ).first()
 
            if not session:
                raise SessionExpiredError("Session expired or revoked")
 
            user = db.query(User).filter(
                User.user_id == int(user_id),
                User.status == "active",
            ).first()
 
            if not user or user.email != email or str(user.account_id) != token_account_id:
                raise SessionExpiredError("Invalid user session")
 
            user_data = {
                "id": str(user.user_id),
                "account_id": str(user.account_id),
                "name": user.full_name,
                "email": user.email,
            }

        request.state.account_id = user_data["account_id"]
        request.state.reference_id = None

        return user_data

    except HTTPException:
        raise
    except (jwt.InvalidTokenError, KeyError, ValueError, TypeError):
        raise SessionExpiredError("Invalid or expired access token")

def _register(data: RegisterAuthorizationRequest):
    email = str(data.email).strip().lower()

    try:
        with SessionLocal() as db:
            created_at = utc_now_naive()
            user = User(
                account_id=0,
                name=data.name.strip(),
                email=email,
                password_hash=hash_password(data.password),
                created_at=created_at,
                updated_at=created_at,
                is_active=True,
            )
            db.add(user)
            db.flush()
            user.account_id = user.user_id
            db.commit()
            account_id = str(user.account_id)
    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    return {
    "account_id": account_id,
    "message": "Account created successfully",
    "user": {
        "name": data.name.strip(),
        "email": email,
    },
}


def _login(data: LoginAuthorizationRequest):
    email = str(data.email).strip().lower()
    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).first()
        user_data = None if user is None else {
            "id": user.id,
            "account_id": str(user.account_id),
            "name": user.name,
            "email": user.email,
            "password_hash": user.password_hash,
            "is_active": user.is_active,
        }

    if (
        not user_data
        or not user_data["is_active"]
        or not verify_password(data.password, user_data["password_hash"])
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
        )

    user_id = user_data["id"]
    account_id = user_data["account_id"]
    login_time = datetime.now(timezone.utc)

    token, jti, expires_at = create_access_token(
        user_id,
        account_id,
        email,
        issued_at=login_time,
    )

    with SessionLocal() as db:
        db.add(AuthSession(
            user_id=int(user_id),
            account_id=int(account_id),
            updated_at=None,
            token=hash_session_id(jti),
            created_at=login_time.replace(tzinfo=None),
            expires_at=expires_at.astimezone(timezone.utc).replace(tzinfo=None),
        ))
        db.commit()

    return {
        "message": "Login successful",
        "account_id": account_id,
        "access_token": token,
        "token_type": "bearer",
        "login_time": login_time.isoformat(),
        "expires_at": expires_at.isoformat(),
        "user": {
            "name": user_data["name"],
            "email": email,
        },
    }


def _reset_password(data: ForgotPasswordAuthorizationRequest):
    """Look up the account by email and overwrite its stored password hash
    with the new password. There is no email-verification token in this
    flow, so anyone who knows the account email can reset it - this matches
    the simple email + new password + confirm password screen requested for
    the login page's "Forgot password" option.
    """

    if len(data.new_password) < 8:
        raise HTTPException(
            status_code=422,
            detail="New password must contain at least 8 characters",
        )

    if data.new_password != data.confirm_password:
        raise HTTPException(
            status_code=422,
            detail="New password and confirm password do not match",
        )

    email = str(data.email).strip().lower()

    with SessionLocal() as db:
        user = db.query(User).filter(User.email == email).first()

        if user is None or not user.is_active:
            raise HTTPException(
                status_code=404,
                detail="No active account found for this email",
            )

        user.password_hash = hash_password(data.new_password)
        user.updated_at = utc_now_naive()

        # Replacing the password invalidates every existing session so a
        # stale/compromised login can no longer be used after the reset.
        db.query(AuthSession).filter(
            AuthSession.user_id == user.user_id
        ).delete()

        db.commit()

    return {
        "message": "Password updated successfully",
        "user": {"email": email},
    }


def _add_user(data: AddUserAuthorizationRequest, current_user: dict):
    """Add a new user to the current account with their own password."""
    email = str(data.email).strip().lower()
    account_id = int(current_user["account_id"])

    try:
        with SessionLocal() as db:
            # Create new user with the provided password
            created_at = utc_now_naive()
            new_user = User(
                account_id=account_id,
                created_by=int(current_user["id"]),
                full_name=data.name.strip(),
                email=email,
                password_hash=hash_password(data.password),
                status="active",
                created_at=created_at,
                updated_at=created_at,
            )
            db.add(new_user)
            db.commit()
            user_id = new_user.user_id

    except IntegrityError:
        raise HTTPException(
            status_code=409,
            detail="Email already registered",
        )

    return {
        "message": "User added successfully",
        "user": {
            "name": data.name.strip(),
            "email": email,
            "account_id": account_id,
        },
    }


@router.post("/api/v1/authorization", summary="Authorization")
def authorization(
    request: Request,
    data: AuthorizationRequest,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):

    if data.action == "register":
        return _register(data)

    if data.action == "login":
        return _login(data)

    if data.action == "forgot_password":
        return _reset_password(data)

    current_user = get_current_user(
        request,
        credentials,
    )

    account_id = str(current_user["account_id"])

    if data.action == "profile":
        return {
            "message": "Profile retrieved successfully",
            "user": current_user,
        }

    if data.action == "logout":

        payload = decode_access_token(
            credentials.credentials
        )

        with SessionLocal() as db:

            session = db.query(AuthSession).filter(
                AuthSession.user_id == int(current_user["id"]),
                AuthSession.account_id == int(current_user["account_id"]),
                AuthSession.token == hash_session_id(payload["jti"]),
            ).first()

            if session:
                db.delete(session)
                db.commit()

        return {
            "account_id": account_id,
            "message": "Logged out successfully",
        }

    if data.action == "add_user":

        result = _add_user(data, current_user)

        return {
            "account_id": account_id,
            **result,
        }

    raise HTTPException(
        status_code=400,
        detail="Unsupported authorization action",
    )


@router.get("/api/v1/users", summary="Get all users for account")
def get_account_users(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    """Retrieve the users the authenticated caller is allowed to see.
 
    The account owner (user_id == account_id) sees every user in the
    account. Any other user only sees themselves plus the users they
    personally added via add_user - never users added by the owner or by
    other account members.
    """

    current_user = get_current_user(
        request,
        credentials,
    )


    account_id = int(current_user["account_id"])
    user_id = int(current_user["id"])
    is_owner = user_id == account_id

    with SessionLocal() as db:
        # Include inactive (soft-deleted) users too, so a deactivated row
        # keeps showing its "inactive" status instead of disappearing after
        # a reload. Only the "deleted" status is hidden entirely.
        query = db.query(User).filter(
            User.account_id == account_id,
            User.status != "deleted"
        )
 
        if not is_owner:
            query = query.filter(
                or_(User.created_by == user_id, User.user_id == user_id)
            )
 
        users = query.order_by(User.created_at).all()

        return {
            "account_id": account_id,
            "message": "Users retrieved successfully",
            "users": [
                {
                    "id": str(user.user_id),
                    "user_id": str(user.user_id),
                    "account_id": str(user.account_id),
                    "name": user.full_name,
                    "email": user.email,
                    "status": user.status,
                    "created_at": user.created_at.isoformat() if user.created_at else None,
                }
                for user in users
            ],
        }


@router.delete("/api/v1/users/{user_id}", summary="Deactivate a user")
def delete_account_user(
    request: Request,
    user_id: int,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
):
    """Soft-delete a user from the account by marking their status inactive."""

    current_user = get_current_user(
        request,
        credentials,
    )


    account_id = int(current_user["account_id"])
    current_user_id = int(current_user["id"])
    is_owner = current_user_id == account_id

    
    
    with SessionLocal() as db:
        user = db.query(User).filter(
            User.user_id == user_id,
            User.account_id == account_id,
        ).first()

        if user is None:
            raise HTTPException(status_code=404, detail="User not found")

        # The account owner's user_id doubles as the account_id itself
        # (see _register), so removing them would orphan the account.
        if user.user_id == account_id:
            raise HTTPException(
                status_code=400,
                detail="The account owner cannot be removed",
            )
        # Non-owners may only remove users they personally created.
        if not is_owner and user.created_by != current_user_id:
            raise HTTPException(
                status_code=403,
                detail="You can only remove users you created",
            )
        
        user.status = "inactive"
        db.commit()

    return {
     "account_id": account_id,
    "message": "User deactivated successfully",
}

