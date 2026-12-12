import { getNonDeletedElements } from "@excalidraw/element";
import { LinearElementEditor } from "@excalidraw/element";
import { isLinearElement, isTextElement } from "@excalidraw/element";

import { arrayToMap, KEYS } from "@excalidraw/common";

import { CaptureUpdateAction } from "@excalidraw/history";

import type { ExcalidrawElement } from "@excalidraw/element/types";

import { selectGroupsForSelectedElements } from "../components/App.selection";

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
    const selectedElements = nonDeletedElements.filter(
      (element) =>
        !(isTextElement(element) && element.containerId) && !element.locked,
    );
    const selectedElementIds = selectedElements.reduce(
      (map: Record<ExcalidrawElement["id"], true>, element) => {
        map[element.id] = true;
        return map;
      },
      {},
    );

    return {
      appState: {
        ...appState,
        ...selectGroupsForSelectedElements(
          {
            editingGroupId: null,
            selectedElementIds,
          },
          nonDeletedElements,
          appState,
          app,
        ),
        selectedLinearElement:
          selectedElements.length === 1 && isLinearElement(selectedElements[0])
            ? new LinearElementEditor(selectedElements[0], arrayToMap(elements))
            : null,
      },
      captureUpdate: CaptureUpdateAction.IMMEDIATELY,
    };
  },
  keyTest: (event) => event[KEYS.CTRL_OR_CMD] && event.key === KEYS.A,
});
