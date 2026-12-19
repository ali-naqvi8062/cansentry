# cansentry

An intrusion detection system for a car's CAN bus that is small and fast enough to run on
the car itself.

It trains a small model on recorded CAN traffic that includes real and simulated attacks,
compiles it with TensorRT, and runs it beside the bus in a Rust process that has to check
every frame as it arrives.

Work in progress.
