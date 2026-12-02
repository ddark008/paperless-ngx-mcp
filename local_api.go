package main

import (
	"fmt"
	"io"
	"net/http"
	"strconv"

	"github.com/spf13/cobra"
)

func checkCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "check",
		Short: "Check Paperless API authentication without printing account details",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			client, closeClient, err := clientFromEnv()
			if err != nil {
				return err
			}
			defer closeClient()
			response, err := client.Get(cmd.Context(), "/api/profile/", nil)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("Paperless profile returned HTTP %d", response.StatusCode)
			}
			return nil
		},
	}
}

func archiveCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "archive DOCUMENT_ID",
		Short: "Download a document's archived file to stdout",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			id, err := strconv.ParseUint(args[0], 10, 64)
			if err != nil || id == 0 {
				return fmt.Errorf("DOCUMENT_ID must be a positive integer")
			}
			client, closeClient, err := clientFromEnv()
			if err != nil {
				return err
			}
			defer closeClient()
			response, err := client.GetRaw(cmd.Context(), fmt.Sprintf("/api/documents/%d/download/", id), nil)
			if err != nil {
				return err
			}
			defer response.Body.Close()
			if response.StatusCode != http.StatusOK {
				return fmt.Errorf("Paperless archive returned HTTP %d", response.StatusCode)
			}
			_, err = io.Copy(cmd.OutOrStdout(), response.Body)
			return err
		},
	}
}
