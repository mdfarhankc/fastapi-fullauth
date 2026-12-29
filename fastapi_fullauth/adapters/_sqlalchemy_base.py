"""Shared async implementation for the SQLAlchemy and SQLModel adapters.

SQLModel is built on SQLAlchemy, so both adapters run the exact same Core/ORM
queries. The only real differences are the model mixin types accepted by each
public constructor (separate class hierarchies) and the adapter name shown in
error messages. Everything else lives here once.

This module is internal: import ``SQLAlchemyAdapter`` or ``SQLModelAdapter``
from their respective modules instead.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from copy import copy
from datetime import datetime, timezone
from typing import Any, TypeVar, cast
from uuid import UUID

from sqlalchemy import CursorResult, Result, delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker
from sqlalchemy.orm import selectinload

from fastapi_fullauth.adapters.base import (
    AbstractUserAdapter,
    AdapterFeature,
    MFAAdapterMixin,
    OAuthAdapterMixin,
    PasskeyAdapterMixin,
    PermissionAdapterMixin,
    RoleAdapterMixin,
    SessionAdapterMixin,
    create_user_extra_fields,
)
from fastapi_fullauth.exceptions import UserAlreadyExistsError
from fastapi_fullauth.types import (
    CreateUserSchemaType,
    MFACredential,
    OAuthAccount,
    PasskeyCredential,
    RefreshToken,
    SessionInfo,
    UserID,
    UserSchemaType,
)
from fastapi_fullauth.utils import normalize_email

_T = TypeVar("_T")


def _as_aware(dt: datetime) -> datetime:
    """Treat a naive datetime (some drivers drop tzinfo on read) as UTC."""
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def _column_python_type(column: Any) -> Any | None:
    try:
        return column.type.python_type
    except NotImplementedError:
        # Custom column types need not expose a Python type; skip the check
        # rather than reject a setup that may be perfectly valid.
        return None


class _BaseSQLAlchemyAdapter(
    AbstractUserAdapter[UserSchemaType, CreateUserSchemaType],
    RoleAdapterMixin,
    PermissionAdapterMixin,
    OAuthAdapterMixin,
    PasskeyAdapterMixin,
    SessionAdapterMixin,
    MFAAdapterMixin,
):
    """Concrete async adapter logic shared by the SQLAlchemy and SQLModel adapters.

    Subclasses provide a precisely typed ``__init__`` for their ORM and forward
    to ``_configure``; they set ``_adapter_name`` for error messages.
    """

    _adapter_name = "the adapter"

    # Set on the bound clone returned by transaction(); None on the startup
    # singleton so normal calls open their own session.
    _tx_session: AsyncSession | None = None

    def _configure(
        self,
        session_maker: async_sessionmaker[Any],
        *,
        user_model: Any,
        refresh_token_model: Any,
        role_model: Any = None,
        user_role_model: Any = None,
        permission_model: Any = None,
        role_permission_model: Any = None,
        oauth_account_model: Any = None,
        passkey_model: Any = None,
        mfa_model: Any = None,
        user_schema: type[UserSchemaType],
        create_user_schema: type[CreateUserSchemaType],
    ) -> None:
        if (role_model is None) != (user_role_model is None):
            raise ValueError("role_model and user_role_model must be provided together.")
        if (permission_model is None) != (role_permission_model is None):
            raise ValueError(
                "permission_model and role_permission_model must be provided together."
            )
        if permission_model is not None and role_model is None:
            raise ValueError(
                "Permissions require role_model and user_role_model to also be provided."
            )

        self._session_maker = session_maker
        self._user_model = user_model
        self._refresh_token_model = refresh_token_model
        self._role_model = role_model
        self._user_role_model = user_role_model
        self._permission_model = permission_model
        self._role_permission_model = role_permission_model
        self._oauth_account_model = oauth_account_model
        self._passkey_model = passkey_model
        self._mfa_model = mfa_model
        self._user_schema = user_schema
        self._create_user_schema = create_user_schema
        self.validate_user_id_type()

    def model_user_id_type(self) -> Any | None:
        columns = list(self._user_model.__table__.primary_key.columns)
        if len(columns) != 1:
            return None
        return _column_python_type(columns[0])

    def related_user_id_types(self) -> dict[str, Any]:
        related = (
            self._refresh_token_model,
            self._user_role_model,
            self._oauth_account_model,
            self._passkey_model,
            self._mfa_model,
        )
        types: dict[str, Any] = {}
        for model in related:
            if model is None:
                continue
            column = model.__table__.columns.get("user_id")
            python_type = None if column is None else _column_python_type(column)
            if python_type is not None:
                types[model.__name__] = python_type
        return types

    # feature label -> the constructor kwargs that feature needs. Used to make
    # _require() and supports_feature() name the exact missing argument(s).
    _FEATURE_REQUIRED_KWARGS: dict[str, tuple[str, ...]] = {
        "Role assignment": ("role_model", "user_role_model"),
        "Permissions": (
            "role_model",
            "user_role_model",
            "permission_model",
            "role_permission_model",
        ),
        "OAuth": ("oauth_account_model",),
        "Passkeys": ("passkey_model",),
        "Two-factor authentication": ("mfa_model",),
    }

    def _require(self, model: _T | None, feature: str) -> _T:
        if model is None:
            kwargs = self._FEATURE_REQUIRED_KWARGS.get(feature)
            needed = f" Pass {', '.join(kwargs)}." if kwargs else ""
            raise RuntimeError(
                f"{feature} requires the corresponding model class passed to "
                f"{self._adapter_name}(...).{needed}"
            )
        return model

    def supports_feature(self, feature: AdapterFeature) -> bool:
        # The SQL adapters inherit every mixin, so isinstance() is always true.
        # Real capability is whether the model class was passed to the constructor.
        return {
            "role": self._role_model is not None,
            "permission": self._permission_model is not None,
            "oauth": self._oauth_account_model is not None,
            "passkey": self._passkey_model is not None,
            "mfa": self._mfa_model is not None,
            "session": True,
        }.get(feature, False)

    # ── Transactions ─────────────────────────────────────────────────

    @asynccontextmanager
    async def transaction(self) -> AsyncIterator["_BaseSQLAlchemyAdapter[Any, Any]"]:
        """Run several adapter calls inside a single transaction.

        Yields an adapter bound to one session. Calls on the yielded object
        commit together when the block exits, or roll back entirely if it
        raises. Calls on the original adapter are unaffected.

            async with adapter.transaction() as tx:
                user = await tx.create_user(...)
                await tx.assign_role(user.id, "admin")

        Works out of the box on PostgreSQL and MySQL. On SQLite the pysqlite/
        aiosqlite driver emits BEGIN lazily, which breaks SAVEPOINT and rollback;
        configure the engine with SQLAlchemy's documented BEGIN-emulation recipe
        for correct behavior there.
        """
        if self._tx_session is not None:
            raise RuntimeError("transaction() cannot be nested.")
        async with self._session_maker() as session, session.begin():
            bound = copy(self)
            bound._tx_session = session
            yield bound

    @asynccontextmanager
    async def _begin(self) -> AsyncIterator[AsyncSession]:
        """Reuse the active transaction's session, or open a short-lived one."""
        if self._tx_session is not None:
            yield self._tx_session
        else:
            async with self._session_maker() as session:
                yield session

    async def _commit(self, session: AsyncSession) -> None:
        """Persist the work, or defer to transaction() when one is active.

        Inside a transaction a flush still emits the SQL, so IntegrityError and
        UPDATE rowcount behave exactly as a commit would; the real commit runs
        when the transaction() block exits.
        """
        if self._tx_session is session:
            await session.flush()
        else:
            await session.commit()

    async def _commit_idempotent(self, session: AsyncSession) -> None:
        """Commit, treating a unique/PK conflict from a concurrent identical
        insert as success (the row another caller raced us to is what we wanted).

        Only swallowed on the standalone path: inside a transaction() the
        conflict poisons the surrounding work and must propagate to the caller.
        """
        if self._tx_session is session:
            await session.flush()
            return
        try:
            await session.commit()
        except IntegrityError:
            await session.rollback()

    async def _insert(self, session: AsyncSession, obj: Any) -> None:
        """Add and flush ``obj``, raising IntegrityError on a constraint conflict
        while leaving the session usable for the caller to recover.

        Inside a transaction the add+flush run in a SAVEPOINT so a conflict rolls
        back only this object; standalone, a failed flush rolls back the session.
        """
        if self._tx_session is session:
            async with session.begin_nested():
                session.add(obj)
                await session.flush()
        else:
            session.add(obj)
            try:
                await session.flush()
            except IntegrityError:
                await session.rollback()
                raise

    @staticmethod
    async def _execute(session: AsyncSession, statement: Any) -> Result[Any]:
        """Run a statement through SQLAlchemy's own ``execute()``.

        SQLModel's ``AsyncSession`` deprecates ``execute()`` in favour of
        ``exec()``, but ``exec()`` does not exist on a plain SQLAlchemy session
        and this base serves both. Its override only delegates to the parent, so
        calling the parent directly is identical and warns for nobody. Results
        stay ``Row`` objects, hence the ``.scalars()`` calls throughout.

        SQLAlchemy infers the row type from the statement at the call site; it
        cannot do that through a helper, so a caller that needs the column type
        narrows it itself.
        """
        # Called unbound with an untyped statement, so the stubs widen the
        # result to Any; the runtime type is the Result this returns.
        return cast("Result[Any]", await AsyncSession.execute(session, statement))

    def _user_query(self) -> Any:
        # Eager-load roles so _to_schema() can read user.roles outside the session
        # without triggering an async refresh.
        query = select(self._user_model)
        if hasattr(self._user_model, "roles"):
            query = query.options(selectinload(self._user_model.roles))
        return query

    def _to_schema(self, user: Any) -> UserSchemaType:
        data = {}
        for field_name in self._user_schema.model_fields:
            val = getattr(user, field_name, None)
            if val is not None:
                data[field_name] = val
        if "roles" in self._user_schema.model_fields and hasattr(user, "roles"):
            data["roles"] = [r.name for r in user.roles]
        return self._user_schema.model_validate(data)

    async def get_user_by_id(self, user_id: UserID) -> UserSchemaType | None:
        async with self._begin() as session:
            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            return self._to_schema(user) if user else None

    async def get_user_by_email(self, email: str) -> UserSchemaType | None:
        return await self.get_user_by_field("email", normalize_email(email))

    async def get_user_by_field(self, field: str, value: str) -> UserSchemaType | None:
        column = getattr(self._user_model, field, None)
        if column is None or field not in self._user_model.__table__.columns:
            # Reject non-column attributes (relationships, methods); otherwise a
            # name like "roles" would build a nonsensical WHERE and error opaquely.
            raise ValueError(f"Model has no column '{field}'")
        if field == "email":
            value = normalize_email(value)
        async with self._begin() as session:
            result = await self._execute(session, self._user_query().where(column == value))
            user = result.scalars().first()
            return self._to_schema(user) if user else None

    async def create_user(
        self, data: CreateUserSchemaType, hashed_password: str | None
    ) -> UserSchemaType:
        async with self._begin() as session:
            extra = create_user_extra_fields(data)
            normalized_email = normalize_email(data.email)
            user = self._user_model(
                email=normalized_email,
                hashed_password=hashed_password,
                **extra,
            )
            try:
                await self._insert(session, user)
            except IntegrityError as e:
                raise UserAlreadyExistsError(
                    f"User with email {normalized_email} already exists"
                ) from e
            # Re-fetch with roles eager-loaded so _to_schema works outside the session.
            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user.id)
            )
            user = result.scalars().first()
            assert user is not None
            await self._commit(session)
            return self._to_schema(user)

    async def update_user(self, user_id: UserID, data: dict[str, Any]) -> UserSchemaType:
        if "email" in data and data["email"] is not None:
            data = {**data, "email": normalize_email(data["email"])}
        async with self._begin() as session:
            if data:
                # Skip an empty UPDATE: update(...).values() with no columns is a
                # compile error in SQLAlchemy. An empty update is a no-op anyway.
                await self._execute(
                    session,
                    update(self._user_model).where(self._user_model.id == user_id).values(**data),
                )
                await self._commit(session)
            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            if user is None:
                raise ValueError(f"User {user_id} not found")
            return self._to_schema(user)

    async def delete_user(self, user_id: UserID) -> None:
        async with self._begin() as session:
            result = await self._execute(
                session, select(self._user_model).where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            if user:
                # The second factor goes explicitly rather than by cascade. The
                # row holds the TOTP secret in plaintext, and SQLite does not
                # enforce foreign keys unless asked, so on that backend
                # ON DELETE CASCADE is a no-op and the secret would outlive the
                # account.
                if self._mfa_model is not None:
                    await self._execute(
                        session, delete(self._mfa_model).where(self._mfa_model.user_id == user_id)
                    )
                await session.delete(user)
                await self._commit(session)

    async def get_user_roles(self, user_id: UserID) -> list[str]:
        if not hasattr(self._user_model, "roles"):
            return []
        async with self._begin() as session:
            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            if user is None:
                return []
            return [r.name for r in user.roles]

    async def get_hashed_password(self, user_id: UserID) -> str | None:
        async with self._begin() as session:
            result = await self._execute(
                session,
                select(self._user_model.hashed_password).where(self._user_model.id == user_id),
            )
            return cast("str | None", result.scalars().first())

    async def set_password(self, user_id: UserID, hashed_password: str) -> None:
        async with self._begin() as session:
            await self._execute(
                session,
                update(self._user_model)
                .where(self._user_model.id == user_id)
                .values(hashed_password=hashed_password),
            )
            await self._commit(session)

    async def store_refresh_token(self, token: RefreshToken) -> None:
        async with self._begin() as session:
            db_token = self._refresh_token_model(
                token=token.token,
                user_id=token.user_id,
                family_id=token.family_id,
                expires_at=token.expires_at,
                revoked=token.revoked,
                user_agent=token.user_agent,
                ip_address=token.ip_address,
            )
            session.add(db_token)
            await self._commit(session)

    async def get_refresh_token(self, token_str: str) -> RefreshToken | None:
        async with self._begin() as session:
            result = await self._execute(
                session,
                select(self._refresh_token_model).where(
                    self._refresh_token_model.token == token_str
                ),
            )
            row = result.scalars().first()
            if row is None:
                return None
            return RefreshToken(
                token=row.token,
                user_id=row.user_id,
                expires_at=row.expires_at,
                family_id=row.family_id,
                revoked=row.revoked,
                user_agent=row.user_agent,
                ip_address=row.ip_address,
            )

    async def revoke_refresh_token(self, token_str: str) -> bool:
        async with self._begin() as session:
            result = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    update(self._refresh_token_model)
                    .where(self._refresh_token_model.token == token_str)
                    .where(self._refresh_token_model.revoked.is_(False))
                    .values(revoked=True),
                ),
            )
            await self._commit(session)
            return result.rowcount == 1

    async def revoke_refresh_token_family(self, family_id: str) -> None:
        async with self._begin() as session:
            await self._execute(
                session,
                update(self._refresh_token_model)
                .where(self._refresh_token_model.family_id == family_id)
                .values(revoked=True),
            )
            await self._commit(session)

    async def revoke_all_user_refresh_tokens(self, user_id: UserID) -> None:
        async with self._begin() as session:
            await self._execute(
                session,
                update(self._refresh_token_model)
                .where(self._refresh_token_model.user_id == user_id)
                .values(revoked=True),
            )
            await self._commit(session)

    async def prune_expired_refresh_tokens(self, before: datetime | None = None) -> int:
        cutoff = before or datetime.now(timezone.utc)
        async with self._begin() as session:
            result = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    delete(self._refresh_token_model).where(
                        self._refresh_token_model.expires_at < cutoff
                    ),
                ),
            )
            await self._commit(session)
            return int(result.rowcount)

    async def list_user_sessions(self, user_id: UserID) -> list[SessionInfo]:
        model = self._refresh_token_model
        now = datetime.now(timezone.utc)
        async with self._begin() as session:
            result = await self._execute(
                session, select(model).where(model.user_id == user_id).order_by(model.created_at)
            )
            rows = result.scalars().all()

        # Group every token by family, then keep families that still have a
        # live token. created_at = family birth, last_used_at = newest rotation.
        families: dict[str, list[Any]] = {}
        for row in rows:
            families.setdefault(row.family_id, []).append(row)

        sessions: list[SessionInfo] = []
        for family_id, tokens in families.items():
            live = [t for t in tokens if not t.revoked and _as_aware(t.expires_at) > now]
            if not live:
                continue
            newest = max(live, key=lambda t: t.created_at)
            sessions.append(
                SessionInfo(
                    family_id=family_id,
                    ip_address=newest.ip_address,
                    user_agent=newest.user_agent,
                    created_at=_as_aware(min(t.created_at for t in tokens)),
                    last_used_at=_as_aware(max(t.created_at for t in tokens)),
                    expires_at=_as_aware(newest.expires_at),
                )
            )
        sessions.sort(key=lambda s: s.last_used_at, reverse=True)
        return sessions

    async def revoke_user_session(self, user_id: UserID, family_id: str) -> bool:
        model = self._refresh_token_model
        async with self._begin() as session:
            # Existence, not UPDATE rowcount: on MySQL an UPDATE that changes no
            # rows (re-revoking an already-revoked family) reports rowcount 0,
            # which would wrongly 404 a session the user still owns. The contract
            # is idempotent: True if a row existed for (user_id, family_id).
            existing = await self._execute(
                session,
                select(model.id)
                .where(model.user_id == user_id)
                .where(model.family_id == family_id)
                .limit(1),
            )
            if existing.first() is None:
                return False
            await self._execute(
                session,
                update(model)
                .where(model.user_id == user_id)
                .where(model.family_id == family_id)
                .values(revoked=True),
            )
            await self._commit(session)
            return True

    async def revoke_user_sessions_except(self, user_id: UserID, keep_family_id: str) -> int:
        model = self._refresh_token_model
        async with self._begin() as session:
            result = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    update(model)
                    .where(model.user_id == user_id)
                    .where(model.family_id != keep_family_id)
                    .where(model.revoked.is_(False))
                    .values(revoked=True),
                ),
            )
            await self._commit(session)
            return int(result.rowcount)

    async def set_user_verified(self, user_id: UserID) -> None:
        async with self._begin() as session:
            await self._execute(
                session,
                update(self._user_model)
                .where(self._user_model.id == user_id)
                .values(is_verified=True),
            )
            await self._commit(session)

    async def assign_role(self, user_id: UserID, role_name: str) -> None:
        role_model = self._require(self._role_model, "Role assignment")

        async with self._begin() as session:
            result = await self._execute(
                session, select(role_model).where(role_model.name == role_name)
            )
            role = result.scalars().first()
            if role is None:
                role = role_model(name=role_name)
                session.add(role)
                await session.flush()

            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            if user and role not in user.roles:
                user.roles.append(role)
                session.add(user)
                await self._commit_idempotent(session)

    async def remove_role(self, user_id: UserID, role_name: str) -> None:
        async with self._begin() as session:
            result = await self._execute(
                session, self._user_query().where(self._user_model.id == user_id)
            )
            user = result.scalars().first()
            if user:
                user.roles = [r for r in user.roles if r.name != role_name]
                session.add(user)
                await self._commit(session)

    # ── Permissions ──────────────────────────────────────────────────

    async def get_permissions_for_roles(self, role_names: list[str]) -> list[str]:
        role_model = self._require(self._role_model, "Permissions")
        permission_model = self._require(self._permission_model, "Permissions")
        role_permission_model = self._require(self._role_permission_model, "Permissions")

        async with self._begin() as session:
            result = await self._execute(
                session,
                select(permission_model.name)
                .join(
                    role_permission_model,
                    permission_model.id == role_permission_model.permission_id,
                )
                .join(role_model, role_model.id == role_permission_model.role_id)
                .where(role_model.name.in_(role_names)),
            )
            return list(set(result.scalars().all()))

    async def get_role_permissions(self, role_name: str) -> list[str]:
        role_model = self._require(self._role_model, "Permissions")
        permission_model = self._require(self._permission_model, "Permissions")
        role_permission_model = self._require(self._role_permission_model, "Permissions")

        async with self._begin() as session:
            result = await self._execute(
                session,
                select(permission_model.name)
                .join(
                    role_permission_model,
                    permission_model.id == role_permission_model.permission_id,
                )
                .join(role_model, role_model.id == role_permission_model.role_id)
                .where(role_model.name == role_name),
            )
            return list(result.scalars().all())

    async def assign_permission_to_role(self, role_name: str, permission: str) -> None:
        role_model = self._require(self._role_model, "Permissions")
        permission_model = self._require(self._permission_model, "Permissions")
        role_permission_model = self._require(self._role_permission_model, "Permissions")

        async with self._begin() as session:
            result = await self._execute(
                session, select(role_model).where(role_model.name == role_name)
            )
            role = result.scalars().first()
            if role is None:
                role = role_model(name=role_name)
                session.add(role)
                await session.flush()

            result = await self._execute(
                session, select(permission_model).where(permission_model.name == permission)
            )
            perm = result.scalars().first()
            if perm is None:
                perm = permission_model(name=permission)
                session.add(perm)
                await session.flush()

            result = await self._execute(
                session,
                select(role_permission_model).where(
                    role_permission_model.role_id == role.id,
                    role_permission_model.permission_id == perm.id,
                ),
            )
            if result.scalars().first() is None:
                session.add(role_permission_model(role_id=role.id, permission_id=perm.id))
                await self._commit_idempotent(session)

    async def remove_permission_from_role(self, role_name: str, permission: str) -> None:
        role_model = self._require(self._role_model, "Permissions")
        permission_model = self._require(self._permission_model, "Permissions")
        role_permission_model = self._require(self._role_permission_model, "Permissions")

        async with self._begin() as session:
            result = await self._execute(
                session, select(role_model).where(role_model.name == role_name)
            )
            role = result.scalars().first()
            if role is None:
                return

            result = await self._execute(
                session, select(permission_model).where(permission_model.name == permission)
            )
            perm = result.scalars().first()
            if perm is None:
                return

            result = await self._execute(
                session,
                select(role_permission_model).where(
                    role_permission_model.role_id == role.id,
                    role_permission_model.permission_id == perm.id,
                ),
            )
            link = result.scalars().first()
            if link:
                await session.delete(link)
                await self._commit(session)

    # ── OAuth ────────────────────────────────────────────────────────

    def _to_oauth_account(self, row: Any) -> OAuthAccount:
        return OAuthAccount(
            provider=row.provider,
            provider_user_id=row.provider_user_id,
            user_id=row.user_id,
            provider_email=row.provider_email,
            access_token=row.access_token,
            refresh_token=row.refresh_token,
            expires_at=row.expires_at,
        )

    async def get_oauth_account(self, provider: str, provider_user_id: str) -> OAuthAccount | None:
        oauth_model = self._require(self._oauth_account_model, "OAuth")
        async with self._begin() as session:
            result = await self._execute(
                session,
                select(oauth_model).where(
                    oauth_model.provider == provider,
                    oauth_model.provider_user_id == provider_user_id,
                ),
            )
            row = result.scalars().first()
            return self._to_oauth_account(row) if row else None

    async def get_user_oauth_accounts(self, user_id: UserID) -> list[OAuthAccount]:
        oauth_model = self._require(self._oauth_account_model, "OAuth")
        async with self._begin() as session:
            result = await self._execute(
                session, select(oauth_model).where(oauth_model.user_id == user_id)
            )
            return [self._to_oauth_account(row) for row in result.scalars().all()]

    async def create_oauth_account(self, data: OAuthAccount) -> OAuthAccount:
        oauth_model = self._require(self._oauth_account_model, "OAuth")
        async with self._begin() as session:
            record = oauth_model(
                provider=data.provider,
                provider_user_id=data.provider_user_id,
                user_id=data.user_id,
                provider_email=data.provider_email,
                access_token=data.access_token,
                refresh_token=data.refresh_token,
                expires_at=data.expires_at,
            )
            try:
                await self._insert(session, record)
            except IntegrityError:
                # Concurrent OAuth callback for the same (provider, provider_user_id)
                # won the insert. Return the existing row; both callers linked the
                # same identity, which is the intended outcome.
                result = await self._execute(
                    session,
                    select(oauth_model).where(
                        oauth_model.provider == data.provider,
                        oauth_model.provider_user_id == data.provider_user_id,
                    ),
                )
                existing = result.scalars().first()
                if existing is not None:
                    return self._to_oauth_account(existing)
                raise
            await self._commit(session)
            return data

    async def update_oauth_account(
        self, provider: str, provider_user_id: str, data: dict[str, Any]
    ) -> OAuthAccount | None:
        oauth_model = self._require(self._oauth_account_model, "OAuth")
        async with self._begin() as session:
            if data:
                await self._execute(
                    session,
                    update(oauth_model)
                    .where(
                        oauth_model.provider == provider,
                        oauth_model.provider_user_id == provider_user_id,
                    )
                    .values(**data),
                )
                await self._commit(session)
            return await self.get_oauth_account(provider, provider_user_id)

    async def delete_oauth_account(self, provider: str, provider_user_id: str) -> None:
        oauth_model = self._require(self._oauth_account_model, "OAuth")
        async with self._begin() as session:
            result = await self._execute(
                session,
                select(oauth_model).where(
                    oauth_model.provider == provider,
                    oauth_model.provider_user_id == provider_user_id,
                ),
            )
            row = result.scalars().first()
            if row:
                await session.delete(row)
                await self._commit(session)

    # ── Passkeys ────────────────────────────────────────────────────

    def _to_passkey(self, row: Any) -> PasskeyCredential:
        return PasskeyCredential(
            id=row.id,
            user_id=row.user_id,
            credential_id=row.credential_id,
            public_key=row.public_key,
            sign_count=row.sign_count,
            device_name=row.device_name,
            transports=row.transports.split(",") if row.transports else [],
            backed_up=row.backed_up,
            created_at=row.created_at,
            last_used_at=row.last_used_at,
        )

    async def get_passkey_by_credential_id(self, credential_id: str) -> PasskeyCredential | None:
        passkey_model = self._require(self._passkey_model, "Passkeys")
        async with self._begin() as session:
            result = await self._execute(
                session, select(passkey_model).where(passkey_model.credential_id == credential_id)
            )
            row = result.scalars().first()
            return self._to_passkey(row) if row else None

    async def get_user_passkeys(self, user_id: UserID) -> list[PasskeyCredential]:
        passkey_model = self._require(self._passkey_model, "Passkeys")
        async with self._begin() as session:
            result = await self._execute(
                session, select(passkey_model).where(passkey_model.user_id == user_id)
            )
            return [self._to_passkey(row) for row in result.scalars().all()]

    async def store_passkey(self, data: PasskeyCredential) -> PasskeyCredential:
        passkey_model = self._require(self._passkey_model, "Passkeys")
        async with self._begin() as session:
            record = passkey_model(
                id=data.id,
                user_id=data.user_id,
                credential_id=data.credential_id,
                public_key=data.public_key,
                sign_count=data.sign_count,
                device_name=data.device_name,
                transports=",".join(data.transports),
                backed_up=data.backed_up,
            )
            session.add(record)
            await self._commit(session)
            return data

    async def update_passkey_sign_count(self, credential_id: str, sign_count: int) -> bool:
        passkey_model = self._require(self._passkey_model, "Passkeys")
        now = datetime.now(timezone.utc)
        async with self._begin() as session:
            result = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    update(passkey_model)
                    .where(passkey_model.credential_id == credential_id)
                    .where(passkey_model.sign_count < sign_count)
                    .values(sign_count=sign_count, last_used_at=now),
                ),
            )
            if result.rowcount == 0:
                # Counter did not advance. Either the authenticator doesn't maintain a
                # counter (both stored and new are 0) or a concurrent writer already wrote
                # a value >= ours. Touch last_used_at for the no-counter case; caller
                # decides whether to reject based on the new_sign_count value.
                await self._execute(
                    session,
                    update(passkey_model)
                    .where(passkey_model.credential_id == credential_id)
                    .values(last_used_at=now),
                )
                await self._commit(session)
                return False
            await self._commit(session)
            return True

    async def delete_passkey(self, passkey_id: UUID) -> None:
        passkey_model = self._require(self._passkey_model, "Passkeys")
        async with self._begin() as session:
            result = await self._execute(
                session, select(passkey_model).where(passkey_model.id == passkey_id)
            )
            row = result.scalars().first()
            if row:
                await session.delete(row)
                await self._commit(session)

    # ── Two-factor authentication ────────────────────────────────────

    def _to_mfa(self, row: Any) -> MFACredential:
        return MFACredential(
            user_id=row.user_id,
            secret=row.secret,
            confirmed_at=row.confirmed_at,
            last_counter=row.last_counter,
            recovery_codes=row.recovery_codes.split(",") if row.recovery_codes else [],
            created_at=row.created_at,
        )

    async def get_mfa(self, user_id: UserID) -> MFACredential | None:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            result = await self._execute(
                session, select(mfa_model).where(mfa_model.user_id == user_id)
            )
            row = result.scalars().first()
            return self._to_mfa(row) if row else None

    async def store_mfa(self, data: MFACredential) -> MFACredential:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            # Replace rather than conflict: restarting an abandoned enrolment is
            # normal. A confirmed row is protected by the flow, not here.
            await self._execute(session, delete(mfa_model).where(mfa_model.user_id == data.user_id))
            session.add(
                mfa_model(
                    user_id=data.user_id,
                    secret=data.secret,
                    confirmed_at=data.confirmed_at,
                    last_counter=data.last_counter,
                    recovery_codes=",".join(data.recovery_codes),
                )
            )
            await self._commit(session)
            return data

    async def confirm_mfa(self, user_id: UserID, recovery_codes: list[str]) -> None:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            await self._execute(
                session,
                update(mfa_model)
                .where(mfa_model.user_id == user_id)
                .values(
                    confirmed_at=datetime.now(timezone.utc),
                    recovery_codes=",".join(recovery_codes),
                ),
            )
            await self._commit(session)

    async def delete_mfa(self, user_id: UserID) -> None:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            await self._execute(session, delete(mfa_model).where(mfa_model.user_id == user_id))
            await self._commit(session)

    async def advance_mfa_counter(self, user_id: UserID, counter: int) -> bool:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            result = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    update(mfa_model)
                    .where(mfa_model.user_id == user_id)
                    .where(mfa_model.last_counter < counter)
                    .values(last_counter=counter),
                ),
            )
            await self._commit(session)
            return result.rowcount == 1

    async def consume_recovery_code(self, user_id: UserID, code_hash: str) -> bool:
        mfa_model = self._require(self._mfa_model, "Two-factor authentication")
        async with self._begin() as session:
            result = await self._execute(
                session, select(mfa_model).where(mfa_model.user_id == user_id)
            )
            row = result.scalars().first()
            if row is None or not row.recovery_codes:
                return False
            codes = row.recovery_codes.split(",")
            if code_hash not in codes:
                return False
            codes.remove(code_hash)

            # Conditional on the value we read, so two callers redeeming the same
            # code cannot both win: the loser's WHERE no longer matches.
            updated = cast(
                "CursorResult[Any]",
                await self._execute(
                    session,
                    update(mfa_model)
                    .where(mfa_model.user_id == user_id)
                    .where(mfa_model.recovery_codes == row.recovery_codes)
                    .values(recovery_codes=",".join(codes)),
                ),
            )
            await self._commit(session)
            return updated.rowcount == 1
