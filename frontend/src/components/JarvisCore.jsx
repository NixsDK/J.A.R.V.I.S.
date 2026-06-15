import { useRef } from "react";
import { Canvas, useFrame } from "@react-three/fiber";

/**
 * A single rotating torus ring. Each ring spins on its own axis/speed so the
 * combined effect reads as a futuristic, gyroscopic A.I. core.
 */
function Ring({ radius, tube, color, speed, axis }) {
  const meshRef = useRef();

  useFrame((_, delta) => {
    if (!meshRef.current) return;
    // Rotate continuously; the chosen axis differs per ring.
    meshRef.current.rotation[axis.primary] += speed * delta;
    meshRef.current.rotation[axis.secondary] += speed * 0.4 * delta;
  });

  return (
    <mesh ref={meshRef}>
      <torusGeometry args={[radius, tube, 16, 100]} />
      <meshStandardMaterial
        color={color}
        emissive={color}
        emissiveIntensity={0.9}
        metalness={0.6}
        roughness={0.2}
        wireframe
      />
    </mesh>
  );
}

/**
 * The central 3D HUD. Renders three concentric torus rings that rotate on
 * different axes plus a glowing core sphere. `alert` flips the palette to red
 * when the backend reports a high-risk connection.
 */
export default function JarvisCore({ alert = false }) {
  const accent = alert ? "#ef4444" : "#22d3ee";
  const accent2 = alert ? "#f97316" : "#38bdf8";
  const accent3 = alert ? "#fca5a5" : "#a5f3fc";

  return (
    <Canvas camera={{ position: [0, 0, 6], fov: 50 }}>
      <ambientLight intensity={0.4} />
      <pointLight position={[10, 10, 10]} intensity={1.2} />
      <pointLight position={[-10, -10, -10]} intensity={0.6} color={accent} />

      {/* Outer ring: slow, tilted on X. */}
      <Ring
        radius={2.4}
        tube={0.03}
        color={accent}
        speed={0.4}
        axis={{ primary: "x", secondary: "z" }}
      />
      {/* Middle ring: medium, spins on Y. */}
      <Ring
        radius={1.8}
        tube={0.04}
        color={accent2}
        speed={0.7}
        axis={{ primary: "y", secondary: "x" }}
      />
      {/* Inner ring: fast, spins on Z. */}
      <Ring
        radius={1.2}
        tube={0.05}
        color={accent3}
        speed={1.1}
        axis={{ primary: "z", secondary: "y" }}
      />

      {/* Glowing energy core at the center. */}
      <mesh>
        <sphereGeometry args={[0.45, 32, 32]} />
        <meshStandardMaterial
          color={accent}
          emissive={accent}
          emissiveIntensity={1.6}
        />
      </mesh>
    </Canvas>
  );
}
