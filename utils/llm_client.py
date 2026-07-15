import requests
import logging
import time

logger = logging.getLogger("LLMClient")

OLLAMA_URL = "http://127.0.0.1:11434/api/generate"
MODEL_NAME = "llama3.2:3b"

def query_llm(prompt: str, timeout: float = 60.0) -> str:
    """
    Send assembled prompt to local Ollama Llama 3.2 3B instance.
    Enforces temperature=0.0 to maximize deterministic behavior.
    """
    payload = {
        "model": MODEL_NAME,
        "prompt": prompt,
        "stream": False,
        "options": {
            "temperature": 0.0
        }
    }
    try:
        response = requests.post(OLLAMA_URL, json=payload, timeout=timeout)
        response.raise_for_status()
        res_data = response.json()
        return res_data.get("response", "").strip()
    except Exception as e:
        logger.error(f"Error communicating with Ollama: {e}")
        raise RuntimeError(f"Ollama execution failed: {e}")

def preload_model() -> None:
    """
    Preloads the configured Llama model into Ollama memory to prevent cold-start latency.
    Runs asynchronously and safely handles any exceptions.
    """
    logger.info("Preloading Ollama model...")
    logger.info(f"Model: {MODEL_NAME}")
    
    payload = {
        "model": MODEL_NAME,
        "prompt": "Respond with exactly one word: READY",
        "stream": False
    }
    
    start_time = time.perf_counter()
    try:
        response = requests.post(OLLAMA_URL, json=payload, timeout=60.0)
        response.raise_for_status()
        duration = time.perf_counter() - start_time
        logger.info("Model preloaded successfully.")
        logger.info(f"Preload time: {duration:.2f} seconds")
        logger.info(f"Model preloaded successfully in {duration:.2f} seconds")
    except Exception as e:
        logger.warning("Warning: Unable to preload Ollama model.")
        logger.warning("Pipeline will continue normally.")
        logger.warning(f"Preload failure details: {e}")


