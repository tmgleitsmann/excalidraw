import { getNonDeletedElements, isTextElement } from "@excalidraw/element";

import { KEYS } from "@excalidraw/common";

import { CaptureUpdateAction } from "@excalidraw/history";

import type { ExcalidrawElement } from "@excalidraw/element/types";

import {
  selectGroupsForSelectedElements,
  withLinearElementEditor,
} from "../components/App.selection";

import { selectAllIcon } from "../components/icons";

import { register } from "./register";

export const actionSelectAll = register({
  name: "selectAll",
  label: "labels.selectAll",
  icon: selectAllIcon,
  trackEvent: { category: "canvas" },
  viewMode: false,
  perform: (elements, appState, value, app) => {
    if (appState.selectedLinearElement?.isEditing) {
      return false;
    }

    const nonDeletedElements = getNonDeletedElements(elements);
    const selectedElementIds = nonDeletedElements
      .filter(
        (element) =>
          !(isTextElement(element) && element.containerId) && !element.locked,
      )
      .reduce((map: Record<ExcalidrawElement["id"], true>, element) => {
        map[element.id] = true;
        return map;
      }, {});

    const selection = selectGroupsForSelectedElements(
      { editingGroupId: null, selectedElementIds },
      nonDeletedElements,
      appState,
      app,
    );

    return {
      appState: {
        ...appState,
        ...withLinearElementEditor(selection, nonDeletedElements, appState),
      },
      captureUpdate: CaptureUpdateAction.IMMEDIATELY,
    };
  },
  keyTest: (event) => event[KEYS.CTRL_OR_CMD] && event.key === KEYS.A,
});
