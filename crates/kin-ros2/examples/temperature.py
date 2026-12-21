"""Print the chip temperature from a Kin board through kin-ros2."""

import rclpy
from rclpy.qos import qos_profile_sensor_data
from std_msgs.msg import Float32


def main():
    rclpy.init()
    node = rclpy.create_node("board_thermometer")
    node.create_subscription(
        Float32,
        "/board/temperature",
        lambda msg: print(f"{msg.data:.1f} °C", flush=True),
        qos_profile_sensor_data,
    )
    try:
        rclpy.spin(node)
    except KeyboardInterrupt:
        pass
    finally:
        node.destroy_node()
        rclpy.try_shutdown()


if __name__ == "__main__":
    main()
