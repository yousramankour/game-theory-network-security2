import NetworkGraph from "@/components/NetworkGraph";
import type { NetworkResponse } from "@/api";

interface Props {
  data: NetworkResponse | null;
}

export default function NetworkTab({ data }: Props) {
  return <NetworkGraph data={data} />;
}
