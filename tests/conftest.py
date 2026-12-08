import os
import shutil

import pytest

from agents.agents import Agent, InProcess
from sentinel.broker import Broker

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SECRET, ADMIN = "test-secret", "test-admin"


@pytest.fixture
def env(tmp_path):
    policy = tmp_path / "policies.yaml"
    shutil.copy(os.path.join(ROOT, "policies", "policies.yaml"), policy)
    broker = Broker(str(policy), str(tmp_path / "audit.jsonl"), SECRET, ADMIN)
    agents = {a: Agent(a, SECRET, InProcess(broker)) for a in ["finance", "hr", "cloud_ops", "security", "support"]}
    return broker, agents, policy, tmp_path / "audit.jsonl"
