from pydantic import BaseModel


class LoginRequest(BaseModel):
    email: str
    password: str


class AddDomainRequest(BaseModel):
    domain: str