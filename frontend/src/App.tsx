import CyberGuardAI from "./CyberGuardAI";
import LegalPage, { legalPath } from "./components/legal/LegalPage";

export default function App() {
  const legal = legalPath(window.location.pathname);
  return legal ? <LegalPage path={legal} /> : <CyberGuardAI />;
}
