from pydantic import Field

from fastapi_fullauth import CreateUserSchema, UserSchema


class UserRead(UserSchema):
    display_name: str = Field(default="", max_length=100)
    roles: list[str] = []


class UserCreate(CreateUserSchema):
    display_name: str = Field(default="", max_length=100)
