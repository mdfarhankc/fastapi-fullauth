import pytest
from app.core.config import Settings
from pydantic import ValidationError

PRODUCTION = {
    "public_url": "https://app.example.com",
    "secret_key": "x" * 32,
    "redis_url": "redis://redis",
    "smtp_host": "smtp.example.com",
}


def test_production_is_the_default_and_lists_everything_missing():
    with pytest.raises(ValidationError) as error:
        Settings()
    for name in ("SECRET_KEY", "PUBLIC_URL", "REDIS_URL", "SMTP_HOST"):
        assert name in str(error.value)


def test_a_complete_production_setup_is_accepted():
    assert Settings(**PRODUCTION).demo is False


def test_the_demo_refuses_to_run_anywhere_but_localhost():
    with pytest.raises(ValidationError, match="only runs on http:"):
        Settings(environment="demo", public_url="https://app.example.com")


def test_production_refuses_the_demo_secret():
    demo = Settings(environment="demo")
    with pytest.raises(ValidationError, match="SECRET_KEY"):
        Settings(**{**PRODUCTION, "secret_key": demo.secret_key.get_secret_value()})


def test_a_refused_start_does_not_print_the_secrets():
    with pytest.raises(ValidationError) as refused:
        Settings(environment="production", secret_key="hunter2" * 6)
    assert "hunter2" not in str(refused.value)
