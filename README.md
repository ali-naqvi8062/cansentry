# cansentry

An intrusion detection system for a car's CAN bus that is small and fast enough to run on
the car itself.

It trains a small model on recorded CAN traffic that includes real and simulated attacks,
compiles it with TensorRT, and runs it beside the bus in a Rust process that has to check
every frame as it arrives.

## Data

The attack data comes from the
[ROAD dataset](https://doi.org/10.5281/zenodo.10462796) by Verma et al., recorded on a real car
at Oak Ridge National Laboratory (CC BY 4.0). It isn't included here apart from short excerpts
used in the tests. Download `road.zip` and unpack it into `data/`.

To see how often each CAN ID is sent and where the attack is:

```
pip install -e .
cansentry stats data/road/attacks/correlated_signal_attack_1.log --top 10
```

Work in progress.
