import os
import shutil
import pytest
from cybershark_forwarder.buffer import DiskBoundedQueue

@pytest.fixture
def temp_buffer(tmp_path):
    buffer_dir = str(tmp_path / "fwd_buffer_test")
    queue = DiskBoundedQueue(buffer_dir=buffer_dir, max_events=10)
    yield queue
    queue.close()
    if os.path.exists(buffer_dir):
        shutil.rmtree(buffer_dir, ignore_errors=True)

def test_buffer_enqueue_and_batch_retrieval(temp_buffer):
    ev1 = {"id": "EVT-001", "eventType": "Logon Success", "host": "HOST-A"}
    ev2 = {"id": "EVT-002", "eventType": "Logon Failure", "host": "HOST-B"}

    assert temp_buffer.enqueue(ev1) is True
    assert temp_buffer.enqueue(ev2) is True
    assert temp_buffer.get_pending_count() == 2

    batch = temp_buffer.get_batch(batch_size=5)
    assert len(batch) == 2
    assert batch[0]["id"] == "EVT-001"
    assert batch[1]["id"] == "EVT-002"

def test_buffer_acknowledgement_and_checkpoint(temp_buffer):
    for i in range(5):
        temp_buffer.enqueue({"id": f"EVT-{i}", "eventType": "Test Event"})

    assert temp_buffer.get_pending_count() == 5

    # Acknowledge first 3
    batch = temp_buffer.get_batch(batch_size=3)
    assert len(batch) == 3
    temp_buffer.acknowledge_batch(len(batch))

    # Next batch should have remaining 2
    remaining = temp_buffer.get_batch(batch_size=5)
    assert len(remaining) == 2
    assert remaining[0]["id"] == "EVT-3"
    assert remaining[1]["id"] == "EVT-4"

def test_buffer_capacity_and_loss_counter(temp_buffer):
    # Buffer max_events = 10
    for i in range(10):
        assert temp_buffer.enqueue({"id": f"EVT-{i}"}) is True

    # 11th event must be dropped and loss counter incremented
    dropped = temp_buffer.enqueue({"id": "EVT-11-OVERFLOW"})
    assert dropped is False
    assert temp_buffer.dropped_count == 1
