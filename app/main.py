import math
import time
from collections import defaultdict, deque
from typing import Deque, Dict

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.database import connect, create_tables
from app.routers import items

# Only these front-end addresses may read the API from a browser (never "*")
ALLOWED_ORIGINS = ["http://localhost:3000", "http://localhost:5173"]

RATE_LIMIT = 10  # requests
RATE_WINDOW = 60  # seconds

# The documentation pages are not counted, so Swagger UI can always be opened
NOT_LIMITED = {"/docs", "/openapi.json"}

# Times of the recent requests of each IP. It lives in memory, so it is reset
# on restart; an API with several servers would keep it in Redis instead.
request_times: Dict[str, Deque[float]] = defaultdict(deque)

setup_connection = connect()
create_tables(setup_connection)
setup_connection.close()

app = FastAPI(title="Hardened API")


@app.middleware("http")
async def rate_limit(request: Request, call_next):
    """Allow each IP at most RATE_LIMIT requests in any RATE_WINDOW seconds."""
    if request.url.path in NOT_LIMITED:
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    now = time.monotonic()
    times = request_times[client_ip]

    # Forget the requests that are older than the window
    while times and now - times[0] >= RATE_WINDOW:
        times.popleft()

    if len(times) >= RATE_LIMIT:
        retry_after = math.ceil(RATE_WINDOW - (now - times[0]))
        return JSONResponse(
            status_code=429,
            content={"detail": "Too Many Requests"},
            headers={"Retry-After": str(retry_after)},
        )

    times.append(now)
    return await call_next(request)


# Added last, so it runs first: 429 responses also get the CORS headers, and
# the browser's preflight (OPTIONS) requests do not use up the rate limit
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["GET", "POST"],  # the only methods this API uses
    allow_headers=["Content-Type"],
)

app.include_router(items.router)
