# vr2bridge

# Building

1. Make the Docker builder image with `docker build -t vr2bridge-builder .` (you only have to do this once)
2. Compile the binary `docker run --rm -v .:/app vr2bridge-builder`