import * as xb from 'xrblocks';
import { OmniConstellationScene } from './scene/OmniConstellationScene.ts';
import { CommandConsole } from './ui/CommandConsole.ts';

document.addEventListener('DOMContentLoaded', () => {
  let consoleUi: CommandConsole | null = null;

  const constellationScene = new OmniConstellationScene({
    onGuardianSelected: (guardianId) => {
      consoleUi?.setSelectedGuardian(guardianId);
    },
    onSentryGateTriggered: () => {
      void consoleUi?.triggerQuickSentryScrub();
    },
    onOpenConsoleTab: (tab) => {
      consoleUi?.openTab(tab);
    },
    onDispose: () => {
      consoleUi?.dispose();
      consoleUi = null;
    },
  });

  xb.add(constellationScene);

  const options = new xb.Options();
  options.reticles.enabled = true;
  options.controllers.visualizeRays = true;
  options.xrButton.showEnterSimulatorButton = true;
  xb.init(options);

  consoleUi = new CommandConsole(constellationScene);
});
