import pytest
from data import generate_data


@pytest.fixture(scope="session")
def dbpath(tmp_path_factory):
    p = tmp_path_factory.mktemp("db") / "fraud.db"
    generate_data.build(p)
    return p


@pytest.fixture(scope="session", autouse=True)
def _warm_retrieval():
    from agent import retrieval
    retrieval.warm_up()


@pytest.fixture
def fresh_db(tmp_path):
    p = tmp_path / "t.db"
    generate_data.build(p)
    return str(p)
