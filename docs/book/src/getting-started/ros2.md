# Connecting ROS 2 to Kin

`kin-ros2` runs a ROS 2 node and a [Kin graph node](../concepts/graph.md) in one process.
It forwards only the topics, services and actions you list. A ROS program uses its usual ROS
interfaces. The Kin device needs no ROS software.

Build from the repository root with `cargo build --release -p kin-ros2`. The bridge uses
`ros2-client` and RustDDS. Building it needs no ROS installation. At startup it reads the
interface files from a ROS installation or a copy of its `share` directories.

## Read a microcontroller's temperature

Use a board publishing `board/temperature` with a catalog schema of one `f32` field, such as
the ESP32-C6 graph firmware from [#138](https://github.com/vboucher07/kin/issues/138).
For a USB connection, put the serial interface in `kin.conf`, replacing the device path
with the board's port. Only one program can use the port at a time.

```text
iface c6 serial device=/dev/ttyACM0 baud=4000000 mtu=512
```

Read the board's **graph** address from its boot log or `kin --config kin.conf graph`.
Replace `NODE` below with that 32-digit hexadecimal address. Save this as `bridge.conf`.

```text
ros-types /opt/ros/jazzy/share
topic to-ros NODE/board/temperature /board/temperature std_msgs/msg/Float32 latest
```

Run the bridge and leave it running.

```sh
target/release/kin-ros2 bridge.conf --kin-config kin.conf
```

In another terminal with ROS 2 Jazzy installed, run the example subscriber.

```sh
. /opt/ros/jazzy/setup.sh
python3 crates/kin-ros2/examples/temperature.py
```

The program prints chip temperature in °C. The bridge converts `board.Temperature.celsius`
to `Float32.data`. It matches fields by position and type, including nested fields.
The names can differ. The Kin node must include the relevant schemas in its catalog.

To try this without hardware, run the following publisher instead of the board, use the
address it prints for `NODE`, and omit `--kin-config kin.conf` so the bridge uses UDP.

```sh
printf 'type board.Temperature\n  celsius: f32\n' > board.kin
kin topic pub board/temperature board.Temperature '{celsius: 21.5}' --types board.kin --latest --rate 10
```

## Choose what crosses

`to-kin` exposes a ROS interface on the bridge's Kin graph address, printed at startup.
For example, with a ROS talker, addition server and Fibonacci action server running, use

```text
ros-types /opt/ros/jazzy/share
topic to-kin /chatter std_msgs/msg/String history=4
service to-kin /add_two_ints example_interfaces/srv/AddTwoInts name=add
action to-kin /fibonacci example_interfaces/action/Fibonacci
```

Substitute the bridge's address for `BRIDGE` in these [graph commands](graph-cli.md).

```sh
kin topic echo BRIDGE/chatter
kin call BRIDGE/add '{a: 2, b: 40}'
kin action send BRIDGE/fibonacci '{order: 5}'
```

`name=` overrides the ROS name without its leading slash. Use it when the ROS name
contains characters Kin disallows, such as uppercase letters. Actions expose a separate
`NAME/feedback` topic. The bridge imports the three sections of an action file as
`pkg.NameGoal`, `pkg.NameResult` and `pkg.NameFeedback`.

`to-ros` exposes a Kin interface on ROS. Give the Kin address and name first, then the
ROS name and type. For example, a second bridge can expose the previous bridge's Kin
interfaces under different ROS names.

```text
ros-types /opt/ros/jazzy/share
ros-node kin_return
topic to-ros BRIDGE/chatter /kin_chatter std_msgs/msg/String
service to-ros BRIDGE/add /kin_add example_interfaces/srv/AddTwoInts
action to-ros BRIDGE/fibonacci /kin_fibonacci example_interfaces/action/Fibonacci
```

Give each bridge its own `--identity FILE` (default `kin-ros2.id`, created on first use).
Avoid forwarding a topic back onto itself. The default node name is `kin_bridge`.
`ros-domain N` overrides `ROS_DOMAIN_ID` (default 0). For services and actions,
`ros-service-mapping` accepts `enhanced` (default), `basic` or `cyclone`.

## Delivery and limits

- Use `latest` for best effort with depth one on ROS and latest-only delivery on Kin.
  Otherwise ROS uses reliable delivery with depth ten. A `to-kin` topic then offers every
  value, while a `to-ros` subscription accepts the Kin publisher's offered reliability.
- `deadline=100` and `lifespan=500` set the corresponding policies in milliseconds on both
  sides. `history=N` on a `to-kin` topic retains N values for late Kin subscribers.
- Add more directories after `ros-types` for custom packages. Include referenced types.
  `ros-bounds string=256 sequence=1024` gives the defaults for otherwise unbounded fields.
  Values must fit the destination's bounds.
- Each action accepts one goal at a time. A second goal is refused while the first runs.
  The bridge forwards feedback and cancellation requests, waits up to an hour for a result
  and retains the latest completed result for ROS clients. A failed Kin service call
  leaves the ROS caller to time out, since ROS services have no error reply.
