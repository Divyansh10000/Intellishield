from backend.agent.memory import AgentMemory
from backend.agent.perception import PerceptionEngine
from backend.services.pipeline import AnalysisPipeline

memory = AgentMemory()
perception = PerceptionEngine()
pipeline = AnalysisPipeline(memory=memory, auto_train=True)
SIMULATION = {"running": False, "thread": None, "stop": False, "events": [], "generated": 0}
MAX_UPLOAD_MB = 10
ALLOWED_EXTENSIONS = {".csv"}
