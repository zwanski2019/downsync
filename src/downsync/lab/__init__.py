"""A local desync lab: an "edge" front-end that speaks HTTP/1.1, HTTP/2 and HTTP/3 on one port and
downgrades every request to HTTP/1.1 for a back-end. Each protocol path can be safe or sloppy, so you
can watch downsync find exactly the paths you broke, and stay quiet on the ones you didn't.

For your own machine only. It listens on 127.0.0.1 by default.
"""
